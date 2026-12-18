"""Built-in secrets detector (issue #15).

Finds API keys, tokens, private keys and passwords written directly in files. The patterns
were written for this project from the token formats each provider publishes (prefixes and
lengths); no pattern was copied from another tool.

Three kinds of rules:
- **Provider rules** match a documented token format (`ghp_...`, `AKIA...`, `sk_live_...`).
  They are precise, so only templates (`xxxx`, `****`, `<...>`) and example values
  (`your-token-here`, AWS's documented `...EXAMPLE` keys) are skipped.
- **Generic rules** (connection strings, `password = "..."`) match a variable name, so they
  also require the value to look like a real secret: no placeholder words, mixed characters
  and enough randomness (Shannon entropy).
- **Weak value rules** are the opposite: a secret that anyone can guess or read in the code,
  such as `os.environ.get("JWT_SECRET", "<value>")` or a password such as `letmein`. Files for tests
  and local development are skipped.

Environment files (`.env`, `.env.local`, `prod.env`, `.env.example`...) are scanned too: a
real secret there leaks the moment the file is committed or shared. They get one extra
rule for the unquoted `NAME=value` lines they use, and a fix hint that fits them (keep the
file out of git) instead of "read it from an environment variable".

Some secrets are not written in the code but still reach every visitor (#168): a variable
whose prefix (`NEXT_PUBLIC_`, `VITE_`...) copies it into the JavaScript of the browser, and a
Supabase key whose role is `service_role`. The role is read in the middle part of the token.

Values are always masked in findings.
"""

from __future__ import annotations

import base64
import binascii
import bisect
import json
import math
import re
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, replace

from zero_token_guard.detectors.base import Detector, SourceFile
from zero_token_guard.detectors.common.files import for_development
from zero_token_guard.detectors.common.names import is_password_name, is_secret_name
from zero_token_guard.detectors.containers import is_dockerfile
from zero_token_guard.detectors.terraform import is_terraform
from zero_token_guard.findings import Finding, Severity
from zero_token_guard.privacy import mask
from zero_token_guard.rules import OWASP_BY_CWE, Rule, register

HINT_TOKEN = "read it from an environment variable or a secrets manager, and revoke this one"
HINT_IMAGE = (
    "pass it when the container starts, or to one RUN step with --mount=type=secret; ENV and "
    "ARG values stay in the image"
)
HINT_VARIABLE = (
    "remove the default and pass the value with a TF_VAR_ environment variable or a secrets "
    "manager; mark the variable sensitive = true"
)
HINT_PRIVATE_KEY = "load the key from a file outside the repository, and replace this key"
HINT_CONNECTION = "build the connection URL from environment variables"
HINT_PASSWORD = "read the value from an environment variable or a secrets manager"
HINT_FALLBACK = "remove the default value, and stop with an error when the variable is missing"
HINT_ENV_FILE = (
    "make sure this file is in .gitignore and never committed; share a .env.example "
    "with placeholders instead"
)
HINT_ENV_TEMPLATE = (
    "this template gets committed: replace the value with a placeholder and revoke the real one"
)

DETECTOR_NAME = "secrets"

CWE_HARDCODED_CREDENTIALS = "CWE-798"
CWE_HARDCODED_PASSWORD = "CWE-259"
CWE_HARDCODED_KEY = "CWE-321"


@dataclass(frozen=True)
class SecretRule:
    """A registered rule (#20) plus how to find it in text."""

    meta: Rule
    pattern: re.Pattern[str]
    #: Regex group holding the secret value (0 = whole match).
    group: int = 1
    #: Generic rules require the value to look random and not like a placeholder.
    generic: bool = False
    #: Rules that only make sense in environment files (`NAME=value` without quotes).
    env_only: bool = False
    #: Rules for one kind of file, such as Dockerfiles (#158) or Terraform files (#161):
    #: tells from the name of a file whether the rule is tried in it.
    only_in: Callable[[str], bool] | None = None
    #: Weak value rules: decides with the name, the value and the file.
    accepts: Callable[[str, str, SourceFile], bool] | None = None
    #: The pattern is only tried in files that have one of these words, in lower case.
    words: tuple[str, ...] = ()

    @property
    def rule_id(self) -> str:
        return self.meta.rule_id

    @property
    def severity(self) -> Severity:
        return self.meta.severity

    @property
    def cwe(self) -> str:
        return self.meta.cwe

    @property
    def fix_hint(self) -> str:
        return self.meta.fix_hint


def _rule(
    rule_id: str,
    title: str,
    pattern: str,
    severity: Severity = Severity.CRITICAL,
    flags: int = 0,
    fix_hint: str = HINT_TOKEN,
    cwe: str = CWE_HARDCODED_CREDENTIALS,
    **kwargs,
) -> SecretRule:
    meta = register(
        Rule(
            rule_id=rule_id,
            title=title,
            severity=severity,
            cwe=cwe,
            owasp=OWASP_BY_CWE[cwe],
            fix_hint=fix_hint,
            cheat_sheet=(
                "Key_Management_Cheat_Sheet"
                if cwe == CWE_HARDCODED_KEY
                else "Secrets_Management_Cheat_Sheet"
            ),
            detector=DETECTOR_NAME,
        )
    )
    return SecretRule(meta, re.compile(pattern, flags), **kwargs)


def _provider(
    rule_id: str,
    title: str,
    pattern: str,
    revoke: str,
    severity: Severity = Severity.CRITICAL,
    word: str = "",
) -> SecretRule:
    """A token of a service, with the way to revoke it in that service. The pattern only runs
    in files that contain `word`, by default the fixed start of the pattern."""
    if not word:
        start = re.match(r"[A-Za-z0-9_\-]+", re.sub(r"^(?:\\b)?\(", "", pattern))
        word = start.group(0) if start else ""
    words = (word.casefold(),) if word else ()
    return _rule(
        rule_id,
        title,
        pattern,
        severity=severity,
        fix_hint=f"read it from an environment variable or a secrets manager, and {revoke}",
        words=words,
    )


def _rules(
    rule_id: str,
    title: str,
    patterns: tuple[tuple[str, Callable[[str, str, SourceFile], bool], tuple[str, ...]], ...],
    fix_hint: str,
) -> list[SecretRule]:
    """One weak value rule that is written in several ways. Each pattern has the name in the
    first group and the value in the second one; the last item is `SecretRule.words`."""
    first = _rule(
        rule_id, title, patterns[0][0], severity=Severity.HIGH, fix_hint=fix_hint, group=2
    )
    return [
        replace(
            first,
            pattern=re.compile(pattern, re.MULTILINE),
            accepts=accepts,
            words=words,
        )
        for pattern, accepts, words in patterns
    ]


#: Secrets that the program itself chooses, so any default value works, also "changeme". A
#: default for the key of another service (`OPENAI_API_KEY`) only matters if it is a real one.
OWN_SECRET_NAME = re.compile(
    r"(?:secret|password|passwd|pwd|passphrase)(?:_?key)?(?:_?base)?$"
    r"|(?:encryption|signing|jwt|session|master|cookie)_?(?:secret_?)?key$",
    re.IGNORECASE,
)
#: What someone else gives: an application registered in another service.
OUTSIDE_SECRET_NAME = re.compile(r"client_?secret|webhook_?secret|api_?secret", re.IGNORECASE)
#: Texts that are not a password, next to a variable named `password`.
NOT_A_PASSWORD = frozenset(
    {"none", "null", "true", "false", "text", "string", "str", "hidden", "required", "optional",
     "missing", "invalid", "empty", "unset", "unknown", "basic", "bearer"}
)  # fmt: skip
#: Languages where `name = "value"` gives a value to a variable.
CODE_EXTENSIONS = frozenset(
    {".py", ".pyw", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts",
     ".java", ".kt", ".cs", ".go",
     ".rb", ".php", ".rs", ".swift", ".scala", ".sh", ".ps1", ".toml", ".ini", ".cfg", ".conf"}
)  # fmt: skip


def _is_fallback(name: str, value: str, source: SourceFile) -> bool:
    if any(marker in value for marker in ("<", "$", "{", "%")) or for_development(source.path):
        return False
    if OWN_SECRET_NAME.search(name) and not OUTSIDE_SECRET_NAME.search(name):
        return value.casefold() not in {"none", "null"}
    return is_secret_name(name) and _looks_like_real_secret(value, name)


def _is_settings_default(name: str, value: str, source: SourceFile) -> bool:
    return "BaseSettings" in source.text and _is_fallback(name, value, source)


def _is_compose_default(name: str, value: str, source: SourceFile) -> bool:
    is_yaml = source.path.suffix.casefold() in {".yml", ".yaml"}
    return is_yaml and _is_fallback(name, value, source)


def _is_simple_password(name: str, value: str, source: SourceFile) -> bool:
    """A password such as `letmein`, but not the name of a field (`user_password`),
    the selector of a page (`password = "#login"`) or a type (`password = "text"`)."""
    if source.path.suffix.casefold() not in CODE_EXTENSIONS or for_development(source.path):
        return False
    if not is_password_name(name) or _is_placeholder(value) or len(set(value)) == 1:
        return False
    lowered = value.casefold()
    words = lowered.strip("0123456789!@#$*._-")
    if lowered in NOT_A_PASSWORD or (words == lowered and is_password_name(value)):
        return False
    return re.fullmatch(r"[\w!@$*&?+.\-]+", value) is not None and not value.startswith((".", "-"))


def _jwt_role(token: str) -> str | None:
    """The `role` written in the middle part of a JSON Web Token, as Supabase keys have."""
    parts = token.split(".")
    if len(parts) != 3:
        return None
    try:
        payload = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return None
    role = payload.get("role") if isinstance(payload, dict) else None
    return role if isinstance(role, str) else None


def _is_service_role(name: str, value: str, source: SourceFile) -> bool:
    return _jwt_role(value) == "service_role"


def _is_private_jwt(name: str, value: str, source: SourceFile) -> bool:
    """A Supabase `anon` key is made to be public: row level security protects the data."""
    return not _is_placeholder(value) and _jwt_role(value) != "anon"


# Provider rules first: when a value matches a provider rule and a generic rule, only the
# provider rule (more precise title and hint) is reported.
RULES: tuple[SecretRule, ...] = (
    _rule("ZTG-SEC-001", "AWS access key ID", r"\b((?:AKIA|ASIA)[A-Z0-9]{16})\b"),
    _rule(
        "ZTG-SEC-002",
        "AWS secret access key",
        r"\baws_?secret_?(?:access_?)?key\b[\"']?\s*[:=]\s*[\"']?"
        r"([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+=])",
        flags=re.IGNORECASE,
    ),
    _rule("ZTG-SEC-003", "GitHub token", r"\b(gh[pousr]_[A-Za-z0-9]{36,255})\b"),
    _rule("ZTG-SEC-004", "GitHub fine-grained token", r"\b(github_pat_[A-Za-z0-9_]{22,255})\b"),
    _rule("ZTG-SEC-005", "GitLab token", r"\b(glpat-[A-Za-z0-9_\-]{20,})"),
    _rule("ZTG-SEC-006", "Stripe live key", r"\b((?:sk|rk)_live_[A-Za-z0-9]{20,})\b"),
    _rule(
        "ZTG-SEC-007",
        "Google API key",
        r"\b(AIza[0-9A-Za-z_\-]{35})(?![0-9A-Za-z_\-])",
        severity=Severity.HIGH,
    ),
    _rule("ZTG-SEC-008", "Slack token", r"\b(xox[abposr]-[A-Za-z0-9\-]{10,})"),
    _rule(
        "ZTG-SEC-009",
        "Slack webhook URL",
        r"(https://hooks\.slack\.com/services/T[A-Za-z0-9_]+/B[A-Za-z0-9_]+/[A-Za-z0-9_]+)",
        severity=Severity.HIGH,
    ),
    _rule(
        "ZTG-SEC-010",
        "Private key",
        # The header must be followed by key data, so code that only mentions the header
        # (e.g. to check a file) is not flagged. "\\n" covers keys written in a string.
        r"(-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----)(?:\s|\\n|\\r)*"
        r"(?:[A-Za-z\-]+:[^\n]*(?:\s|\\n)+)*[A-Za-z0-9+/=]{40}",
        fix_hint=HINT_PRIVATE_KEY,
        cwe=CWE_HARDCODED_KEY,
    ),
    _rule(
        "ZTG-SEC-011",
        "OpenAI API key",
        r"\b(sk-(?:proj|svcacct|admin)-[A-Za-z0-9_\-]{20,}"
        r"|sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20})",
    ),
    _rule("ZTG-SEC-012", "Anthropic API key", r"\b(sk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_\-]{20,})"),
    _rule(
        "ZTG-SEC-013",
        "SendGrid API key",
        r"\b(SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43})(?![A-Za-z0-9_\-])",
    ),
    _rule("ZTG-SEC-014", "npm access token", r"\b(npm_[A-Za-z0-9]{36})\b"),
    _rule("ZTG-SEC-015", "PyPI API token", r"\b(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{50,})"),
    _rule(
        "ZTG-SEC-016", "Hugging Face token", r"\b(hf_[A-Za-z0-9]{34,})\b", severity=Severity.HIGH
    ),
    _rule(
        "ZTG-SEC-017",
        "Telegram bot token",
        r"\b(\d{8,10}:AA[A-Za-z0-9_\-]{33})(?![A-Za-z0-9_\-])",
        severity=Severity.HIGH,
    ),
    _rule(
        "ZTG-SEC-018",
        "Azure storage account key",
        r"AccountKey=([A-Za-z0-9+/]{86}==)",
        flags=re.IGNORECASE,
    ),
    # Newer services (#167). Each format comes from the page linked above it. The ones marked
    # "console" have no public specification: the prefix is the one their console shows,
    # and it is distinctive enough to be found without false positives.
    # https://supabase.com/docs/guides/api/api-keys
    _provider(
        "ZTG-SEC-027",
        "Supabase secret key",
        r"\b(sb_secret_[A-Za-z0-9_\-]{20,})",
        "create a new secret key in Project Settings > API Keys and delete this one",
    ),
    # https://openrouter.ai/docs/api/reference/authentication
    _provider(
        "ZTG-SEC-028",
        "OpenRouter API key",
        r"\b(sk-or-v1-[0-9a-f]{64})\b",
        "delete the key in the OpenRouter settings and create a new one",
    ),
    # console: https://console.groq.com/keys
    _provider(
        "ZTG-SEC-029",
        "Groq API key",
        r"\b(gsk_[A-Za-z0-9]{48,})\b",
        "delete the key in the GroqCloud console and create a new one",
    ),
    # console: https://console.x.ai
    _provider(
        "ZTG-SEC-030",
        "xAI API key",
        r"\b(xai-[A-Za-z0-9]{70,})\b",
        "delete the key in the xAI console and create a new one",
    ),
    # console: https://docs.perplexity.ai/docs/admin/api-key-management
    _provider(
        "ZTG-SEC-031",
        "Perplexity API key",
        r"\b(pplx-[A-Za-z0-9]{40,})\b",
        "delete the key in the API settings of Perplexity and create a new one",
    ),
    # https://replicate.com/docs/topics/security/api-tokens
    _provider(
        "ZTG-SEC-032",
        "Replicate API token",
        r"\b(r8_[A-Za-z0-9]{37})\b",
        "disable the token in the Replicate account settings and create a new one",
    ),
    # https://docs.digitalocean.com/notes/2022/api-token-format
    _provider(
        "ZTG-SEC-033",
        "DigitalOcean token",
        r"\b(do[por]_v1_[0-9a-f]{64})\b",
        "delete the token in the control panel (API > Tokens) and create a new one",
    ),
    # https://vercel.com/docs/accounts/access-tokens
    _provider(
        "ZTG-SEC-034",
        "Vercel access token",
        r"\b(vcp_[A-Za-z0-9]{24,})\b",
        "delete the token in the Vercel account settings and create a new one",
    ),
    # https://developers.cloudflare.com/fundamentals/api/get-started/token-formats
    _provider(
        "ZTG-SEC-035",
        "Cloudflare API token",
        r"\b(cf(?:k|ut|at)_[A-Za-z0-9]{40}[A-Za-z0-9_\-]*)",
        "roll or delete the token in the Cloudflare dashboard (API Tokens)",
    ),
    # console: https://docs.docker.com/security/access-tokens/personal-access-tokens/
    _provider(
        "ZTG-SEC-036",
        "Docker Hub access token",
        r"\b(dckr_pat_[A-Za-z0-9_\-]{24,})",
        "delete the token in Docker Home (Personal access tokens) and create a new one",
    ),
    # console: https://docs.databricks.com/aws/en/dev-tools/auth/pat
    _provider(
        "ZTG-SEC-037",
        "Databricks access token",
        r"\b(dapi[0-9a-f]{32}(?:-\d+)?)\b",
        "revoke the token in the workspace (Settings > Developer > Access tokens)",
    ),
    # https://shopify.dev/changelog/length-of-the-shopify-access-token-is-increasing
    _provider(
        "ZTG-SEC-038",
        "Shopify access token",
        r"\b(shp(?:at|ca|pa)_[0-9a-fA-F]{32})\b",
        "rotate the credentials of the app in the Shopify admin",
    ),
    # console: https://linear.app/docs/api-and-webhooks
    _provider(
        "ZTG-SEC-039",
        "Linear API key",
        r"\b(lin_api_[A-Za-z0-9]{40})\b",
        "revoke the key in Settings > Security & access > Personal API keys",
    ),
    # https://developers.notion.com/guides/authorization/credential-security
    _provider(
        "ZTG-SEC-040",
        "Notion integration secret",
        r"\b(ntn_[A-Za-z0-9]{40,})\b",
        "refresh the secret of the integration in its Notion settings",
    ),
    # https://docs.sentry.io/security-legal-pii/security/token-formats/
    _provider(
        "ZTG-SEC-041",
        "Sentry auth token",
        r"\b(sntryu_[0-9a-f]{64}|sntrys_[A-Za-z0-9+/=]{40,}_[A-Za-z0-9+/=_\-]{40,})",
        "revoke the token in the Sentry settings (Auth Tokens) and create a new one",
    ),
    # console: https://support.google.com/cloud/answer/15549257
    _provider(
        "ZTG-SEC-042",
        "Google OAuth client secret",
        r"\b(GOCSPX-[A-Za-z0-9_\-]{28})(?![A-Za-z0-9_\-])",
        "add a new client secret in the Google Cloud console and disable this one",
    ),
    # https://discord.com/developers/docs/resources/webhook
    _provider(
        "ZTG-SEC-043",
        "Discord webhook URL",
        r"(https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d{17,20}/"
        r"[A-Za-z0-9_\-]{60,})",
        "delete the webhook in the channel settings (Integrations) and create a new one",
        severity=Severity.HIGH,
        word="/api/webhooks/",
    ),
    # https://docs.stripe.com/webhooks
    _provider(
        "ZTG-SEC-044",
        "Stripe webhook secret",
        r"\b(whsec_[A-Za-z0-9]{32,})\b",
        "roll the signing secret of the endpoint in the Stripe dashboard",
        severity=Severity.HIGH,
    ),
    _rule(
        "ZTG-SEC-019",
        "Password in connection URL",
        r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|mssql|sqlserver"
        r"|oracle|s?ftp|smtps?|ldaps?)://[^\s:/@\"'`]+:([^\s@/\"'`]+)@[^\s\"'`]+",
        severity=Severity.HIGH,
        fix_hint=HINT_CONNECTION,
        cwe=CWE_HARDCODED_PASSWORD,
        flags=re.IGNORECASE,
        words=("://",),
        generic=True,
    ),
    # Placed before ZTG-SEC-020 so a quoted value in an environment file is reported once,
    # with the hint that fits the file.
    _rule(
        "ZTG-SEC-022",
        "Secret in environment file",
        r"^[ \t]*(?:export[ \t]+)?([A-Za-z0-9_]*(?:password|passwd|pwd|secret|token|api_?key"
        r"|access_?key|private_?key|credentials?)[A-Za-z0-9_]*)[ \t]*=[ \t]*"
        r"([\"']?)([^\"'\s]{8,})\2[ \t\r]*(?:#[^\n]*)?$",
        severity=Severity.HIGH,
        fix_hint=HINT_ENV_FILE,
        cwe=CWE_HARDCODED_PASSWORD,
        flags=re.IGNORECASE | re.MULTILINE,
        group=3,
        generic=True,
        env_only=True,
    ),
    # `ENV NAME=value`, `ENV NAME value` and `ARG NAME=value` of a Dockerfile (#158): the
    # value stays in every layer of the image, for anyone who pulls it.
    _rule(
        "ZTG-SEC-045",
        "Secret in a container image",
        r"^[ \t]*(?:ENV|ARG)[ \t]+([A-Za-z0-9_]*(?:password|passwd|pwd|secret|token|api_?key"
        r"|access_?key|private_?key|credentials?)[A-Za-z0-9_]*)(?:[ \t]*=[ \t]*|[ \t]+)"
        r"([\"']?)([^\"'\s]{8,})\2[ \t\r]*(?:\\)?$",
        severity=Severity.HIGH,
        fix_hint=HINT_IMAGE,
        cwe=CWE_HARDCODED_PASSWORD,
        flags=re.IGNORECASE | re.MULTILINE,
        group=3,
        generic=True,
        only_in=is_dockerfile,
    ),
    # `variable "db_password" { default = "..." }` of Terraform (#161): the default is in the
    # repository, and in the state file of every run.
    _rule(
        "ZTG-SEC-046",
        "Secret as the default of a Terraform variable",
        r"\bvariable[ \t]+\"([A-Za-z0-9_-]*(?:password|passwd|pwd|secret|token|api_?key"
        r"|access_?key|private_?key|credentials?)[A-Za-z0-9_-]*)\"[ \t]*\{[^{}]*?"
        r"\bdefault[ \t]*=[ \t]*\"([^\"\s$]{8,})\"",
        severity=Severity.HIGH,
        fix_hint=HINT_VARIABLE,
        cwe=CWE_HARDCODED_PASSWORD,
        flags=re.IGNORECASE,
        group=2,
        generic=True,
        words=("variable",),
        only_in=is_terraform,
    ),
    _rule(
        "ZTG-SEC-020",
        "Hardcoded password or secret",
        r"\b([A-Za-z0-9_]*(?:password|passwd|pwd|secret|api_?key|access_?token|auth_?token"
        r"|client_?secret|private_?key)[A-Za-z0-9_]*)[\"']?\s*(?::=|=>|:|=)\s*"
        r"[\"']([^\"'\s]{8,})[\"']",
        severity=Severity.HIGH,
        fix_hint=HINT_PASSWORD,
        cwe=CWE_HARDCODED_PASSWORD,
        flags=re.IGNORECASE,
        words=(
            "password",
            "passwd",
            "pwd",
            "secret",
            "apikey",
            "api_key",
            "token",
            "privatekey",
            "private_key",
        ),
        group=2,
        generic=True,
    ),
    # Placed before ZTG-SEC-021, which would report the same token with medium severity.
    _rule(
        "ZTG-SEC-026",
        "Supabase service role key",
        r"\b(eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})",
        fix_hint="this key skips row level security: keep it on the server only, and rotate it",
        accepts=_is_service_role,
        words=("eyj",),
    ),
    _rule(
        "ZTG-SEC-021",
        "JSON Web Token",
        r"\b(eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})",
        severity=Severity.MEDIUM,
        accepts=_is_private_jwt,
    ),
    *_rules(
        "ZTG-SEC-023",
        "Secret with a fallback in the code",
        (
            # os.environ.get("JWT_SECRET", "<value>"), env("JWT_SECRET", default="<value>")
            (
                r"(?:\benviron\.get|\bgetenv|\benv(?:\.str)?|\bconfig)\(\s*[\"'](\w+)[\"']\s*,\s*"
                r"(?:default\s*=\s*)?[\"']([^\"'\n]+)[\"']",
                _is_fallback,
                ("environ.get", "getenv", "env(", "env.str(", "config("),
            ),
            # os.environ.get("JWT_SECRET") or "<value>"
            (
                r"(?:\benviron\.get|\bgetenv)\(\s*[\"'](\w+)[\"']\s*\)\s*or\s*"
                r"[\"']([^\"'\n]+)[\"']",
                _is_fallback,
                ("environ.get", "getenv"),
            ),
            # process.env.JWT_SECRET || '<value>', Deno.env.get("JWT_SECRET") ?? "<value>"
            (
                r"\benv(?:\.get\(\s*|\[|\.)[\"']?(\w+)[\"']?\s*[\])]?\s*(?:\|\||\?\?)\s*"
                r"[\"'`]([^\"'`\n]+)[\"'`]",
                _is_fallback,
                ("env.", "env["),
            ),
            # class Settings(BaseSettings): secret_key: str = "<value>"
            (
                r"^[ \t]+(\w+)\s*:\s*[\w\[\]| .]+=\s*"
                r"(?:(?:SecretStr|Field)\(\s*(?:default\s*=\s*)?)?"
                r"[\"']([^\"'\n]+)[\"']",
                _is_settings_default,
                ("basesettings",),
            ),
            # Docker Compose: ${POSTGRES_PASSWORD:-postgres}
            (r"\$\{(\w+):?-([^}\n]+)\}", _is_compose_default, ("${",)),
        ),
        fix_hint=HINT_FALLBACK,
    ),
    _rule(
        "ZTG-SEC-024",
        "Simple password in the code",
        r"(?<![\w$-])([\w$]*(?:password|passwd|pwd|passphrase|passcode))(?:\s*:\s*\w+)?\s*:?=\s*"
        r"[\"']([^\"'\s]{3,64})[\"']",
        severity=Severity.HIGH,
        fix_hint=HINT_PASSWORD,
        cwe=CWE_HARDCODED_PASSWORD,
        flags=re.IGNORECASE,
        group=2,
        accepts=_is_simple_password,
        words=("password", "passwd", "pwd", "passphrase", "passcode"),
    ),
)

PUBLIC_SECRET_RULE = register(
    Rule(
        rule_id="ZTG-SEC-025",
        title="Server secret in a public variable",
        severity=Severity.HIGH,
        cwe="CWE-200",
        owasp=OWASP_BY_CWE["CWE-200"],
        fix_hint=(
            "read it only in server code, without the public prefix, and revoke it: "
            "the browser already received it"
        ),
        cheat_sheet="Secrets_Management_Cheat_Sheet",
        detector=DETECTOR_NAME,
    )
)
#: Prefixes that copy a variable into the JavaScript of the browser: Next.js, Vite, Create
#: React App, Expo, Nuxt, Gatsby, and SvelteKit or Astro (`PUBLIC_`).
PUBLIC_VARIABLE = re.compile(
    r"\b(?:NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC|NUXT_PUBLIC|GATSBY|PUBLIC)_([A-Z0-9_]+)\b"
)
#: Names of values that only a server may have.
SERVER_ONLY_NAME = re.compile(
    r"SECRET|SERVICE_?ROLE|SERVICE_KEY|PRIVATE_KEY|PASSWORD|PASSWD|ADMIN_KEY|MASTER_KEY"
    r"|DATABASE_URL|POSTGRES_URL|MONGODB_URI"
    r"|(?:^|_)(?:OPENAI|ANTHROPIC|CLAUDE|GEMINI|GROQ|MISTRAL|COHERE|REPLICATE|DEEPSEEK"
    r"|PERPLEXITY|OPENROUTER|TOGETHER|FIREWORKS|ELEVENLABS|HUGGING_?FACE|HF|RESEND|SENDGRID"
    r"|MAILGUN|POSTMARK|TWILIO)(?:_[A-Z0-9]+)*_(?:API_KEY|KEY|TOKEN)$"
)
#: Keys made to be public, and names about a secret that are not the secret.
PUBLIC_BY_DESIGN = re.compile(
    r"PUBLISHABLE|ANON|PUBLIC_KEY|SITE_KEY|CLIENT_ID"
    r"|_(?:LENGTH|LEN|MIN|MAX|REGEX|PATTERN|POLICY|HINT|FIELD|LABEL|NAME|PATH|HEADER|ENABLED)$"
)
#: Files whose code goes to the browser.
BROWSER_CODE_EXTENSIONS = frozenset(
    {
        ".js",
        ".jsx",
        ".ts",
        ".tsx",
        ".mjs",
        ".cjs",
        ".mts",
        ".cts",
        ".vue",
        ".svelte",
        ".astro",
        ".html",
    }
)
ENV_DEFINITION = re.compile(r"^[ \t]*(?:export[ \t]+)?([A-Za-z0-9_]+)[ \t]*=", re.MULTILINE)
#: `'use client'` at the top of a React component: the whole file runs in the browser.
USE_CLIENT = re.compile(r"\A(?:\s|//[^\n]*\n|/\*.*?\*/)*[\"']use client[\"']", re.DOTALL)
SERVER_VARIABLE = re.compile(r"\b(?:process\.env|import\.meta\.env)\.([A-Z0-9_]+)\b")


def _is_server_only(name: str) -> bool:
    return bool(SERVER_ONLY_NAME.search(name)) and not PUBLIC_BY_DESIGN.search(name)


def _public_secrets(source: SourceFile, env_kind: str | None) -> list[tuple[int, str]]:
    """Positions and messages of server secrets that the browser receives: defined in an
    environment file or read in the code with a public prefix, or read in a "use client"
    file. Each name is reported once per file."""
    text = source.text
    found: dict[str, tuple[int, str]] = {}
    title = PUBLIC_SECRET_RULE.title
    if env_kind is not None:
        for match in ENV_DEFINITION.finditer(text):
            name = match.group(1)
            public = PUBLIC_VARIABLE.fullmatch(name)
            if public and _is_server_only(public.group(1)):
                found.setdefault(name, (match.start(1), f"{title}: {name}"))
        return list(found.values())
    if source.path.suffix.casefold() not in BROWSER_CODE_EXTENSIONS:
        return []
    if for_development(source.path):
        return []
    for match in PUBLIC_VARIABLE.finditer(text):
        if _is_server_only(match.group(1)):
            found.setdefault(match.group(0), (match.start(), f"{title}: {match.group(0)}"))
    if USE_CLIENT.match(text):
        for match in SERVER_VARIABLE.finditer(text):
            name = match.group(1)
            if not PUBLIC_VARIABLE.fullmatch(name) and _is_server_only(name):
                message = f'{title}: {match.group(0)} is read in a "use client" file'
                found.setdefault(name, (match.start(), message))
    return list(found.values())


#: Words that mark a value as an example or a template, not a real secret.
PLACEHOLDER_WORDS = (
    "example", "sample", "dummy", "placeholder", "changeme", "change_me", "change-me",
    "your", "redacted", "todo", "fixme", "insert", "replace", "fake", "test",
    "process.env", "os.environ", "getenv",
)  # fmt: skip

#: Variable names that hold the *name* or location of a secret, not the secret itself.
NON_SECRET_NAME_SUFFIXES = (
    "_name", "_names", "_field", "_label", "_url", "_uri", "_path", "_file", "_env", "_var",
    "_header", "_param", "_prompt", "_policy", "_length", "_len", "_min", "_max", "_regex",
    "_pattern", "_hash", "_id", "_type",
)  # fmt: skip

TEMPLATE_MARKERS = ("<", ">", "${", "{{", "%s", "%(", "*" * 4, "x" * 8, "X" * 8, "." * 6)

MIN_GENERIC_ENTROPY = 3.0

NEWLINE = re.compile("\n")


class SecretsDetector(Detector):
    name = DETECTOR_NAME

    # Correccion - Poll: environment files (.env, .env.local...) used to be skipped; they are
    # now scanned, with an extra rule for unquoted NAME=value lines and a fitting fix hint.
    # Correccion - Poll: also reports server secrets that the browser receives (#168).
    # Correccion - Poll: reads the ENV and ARG lines of Dockerfiles (#158).
    # Correccion - Poll: the rules for one kind of file use `only_in`, also for Terraform (#161).
    def scan(self, source: SourceFile) -> list[Finding]:
        text = source.text
        line_starts = [0] + [match.end() for match in NEWLINE.finditer(text)]
        findings: list[Finding] = []
        covered: list[tuple[int, int]] = []
        env_kind = _env_file_kind(source.path.name)
        lowered = text.casefold()

        for rule in RULES:
            if rule.env_only and env_kind is None:
                continue
            if rule.only_in and not rule.only_in(source.path.name):
                continue
            if rule.words and not any(word in lowered for word in rule.words):
                continue
            for match in rule.pattern.finditer(text):
                start, end = match.span(rule.group)
                value = match.group(rule.group)
                if any(start < c_end and c_start < end for c_start, c_end in covered):
                    continue
                if rule.accepts:
                    if not rule.accepts(match.group(1), value, source):
                        continue
                elif rule.generic:
                    # The variable name is group 1 when the value is in a later group.
                    name = match.group(1) if rule.group >= 2 else ""
                    if not _looks_like_real_secret(value, name):
                        continue
                elif _is_placeholder(value):
                    continue
                covered.append((start, end))
                findings.append(
                    rule.meta.finding(
                        source.path,
                        bisect.bisect_right(line_starts, start),
                        message=f"{rule.meta.title}: {mask(value)}",
                        fix_hint=_fix_hint(rule, env_kind),
                    )
                )
        for start, message in _public_secrets(source, env_kind):
            line = bisect.bisect_right(line_starts, start)
            findings.append(PUBLIC_SECRET_RULE.finding(source.path, line, message=message))
        findings.sort(key=lambda f: f.line)
        return findings


def shannon_entropy(value: str) -> float:
    """Bits per character: about 2-3 for words, 4 or more for random keys."""
    if not value:
        return 0.0
    counts = Counter(value)
    total = len(value)
    return -sum(n / total * math.log2(n / total) for n in counts.values())


def _is_placeholder(value: str) -> bool:
    """Templates (`${VAR}`, `<...>`, `xxxx`) and example values (`your-token-here`)."""
    lowered = value.casefold()
    return any(marker in value for marker in TEMPLATE_MARKERS) or any(
        word in lowered for word in PLACEHOLDER_WORDS
    )


def _looks_like_real_secret(value: str, name: str = "") -> bool:
    lowered = value.casefold()
    if name and name.casefold().endswith(NON_SECRET_NAME_SUFFIXES):
        return False
    if _is_placeholder(value):
        return False
    if lowered.startswith(("http://", "https://", "/", "./", "../")):
        return False
    if name and lowered == name.casefold():
        return False
    # Require a digit or mixed case: plain identifiers and words are not secrets.
    has_digit = any(char.isdigit() for char in value)
    mixed_case = any(char.islower() for char in value) and any(char.isupper() for char in value)
    if not (has_digit or mixed_case):
        return False
    return shannon_entropy(value) >= MIN_GENERIC_ENTROPY


ENV_TEMPLATE_SUFFIXES = (".example", ".sample", ".template", ".dist", ".defaults")


# Correccion - Poll: replaces the check that skipped local .env files; it now only tells
# which kind of environment file it is, so every one of them is scanned.
def _env_file_kind(name: str) -> str | None:
    """Return "local" for `.env`, `.env.local` or `prod.env`, "template" for `.env.example`
    and similar files meant to be committed, and None for any other file."""
    lowered = name.casefold()
    if lowered.startswith(".env.") and lowered.endswith(ENV_TEMPLATE_SUFFIXES):
        return "template"
    if lowered == ".env" or lowered.startswith(".env.") or lowered.endswith(".env"):
        return "local"
    return None


def _fix_hint(rule: SecretRule, env_kind: str | None) -> str:
    """In an environment file the value is already outside the code, so "read it from an
    environment variable" does not apply: keep the file out of git instead."""
    if env_kind == "local":
        return HINT_ENV_FILE
    if env_kind == "template":
        return HINT_ENV_TEMPLATE
    return rule.fix_hint
