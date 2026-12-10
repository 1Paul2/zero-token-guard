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

Values are always masked in findings.
"""

from __future__ import annotations

import bisect
import math
import re
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, replace

from zero_token_guard.detectors.base import Detector, SourceFile
from zero_token_guard.detectors.common.files import for_development
from zero_token_guard.detectors.common.names import is_password_name, is_secret_name
from zero_token_guard.findings import Finding, Severity
from zero_token_guard.privacy import mask
from zero_token_guard.rules import OWASP_BY_CWE, Rule, register

HINT_TOKEN = "read it from an environment variable or a secrets manager, and revoke this one"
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
    {".py", ".pyw", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".java", ".kt", ".cs", ".go",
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
    _rule(
        "ZTG-SEC-021",
        "JSON Web Token",
        r"\b(eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})",
        severity=Severity.MEDIUM,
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
