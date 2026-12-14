"""Secrets detector (issue #15). The vulnerable and safe example of each rule live in
tests/rules/ (#21); fake tokens come from fakes.py."""

import io
import json
from pathlib import Path

import pytest

import fakes
from fakes import (
    ANTHROPIC,
    AWS_ID,
    GITHUB,
    JWT,
    PASSWORD,
    SUPABASE_ANON,
    SUPABASE_SERVICE_ROLE,
    rnd,
)
from zero_token_guard.detectors import SecretsDetector, SourceFile, default_detectors
from zero_token_guard.detectors.secrets import RULES, shannon_entropy
from zero_token_guard.findings import Severity
from zero_token_guard.hook import main


def scan(text, name="app.py"):
    return SecretsDetector().scan(SourceFile(Path(name), text))


# --- generic rules: avoid false positives ---------------------------------------------------


@pytest.mark.parametrize(
    "line",
    [
        'password = os.environ["DB_PASSWORD"]',
        "const apiKey = process.env.API_KEY;",
        'PASSWORD_FIELD = "password_input"',
        'password = "changeme123"',
        'api_key = "your-api-key-here"',
        'secret_name = "Prod-Db-Secret-2"',
        'password_hint = "Must contain 8 characters"',
        'password = "password"',
        'password = "${DB_PASSWORD}"',
        'password = "<your password>"',
        'password = "********"',
        'api_key = "{{ api_key }}"',
        'secret = "development"',
        'secret_url = "https://vault.internal/secret"',
        'TEST_PASSWORD = "Test1234!"',
        'password = "aaaaaaaa"',
    ],
)
def test_generic_rule_false_positives(line):
    assert scan(line) == []


@pytest.mark.parametrize(
    "line",
    [
        'password = "Tr0ub4dor&3xK"',  # ztg-ignore: ZTG-SEC-020
        'self.secret_key = "q8Fz2LmX9vRt"',  # ztg-ignore: ZTG-SEC-020
        '"db_password": "N9v!xQ2rT7wE"',  # ztg-ignore: ZTG-SEC-020
        "const clientSecret = 'Zm8kP3qR7sT1vW';",  # ztg-ignore: ZTG-SEC-020
        'API_KEY := "Hk3mN8pQ2rS5tV9w"',  # ztg-ignore: ZTG-SEC-020
    ],
)
def test_generic_rule_true_positives(line):
    assert [f.rule_id for f in scan(line)] == ["ZTG-SEC-020"]


# --- behavior -------------------------------------------------------------------------------


def test_secret_is_masked_in_the_message():
    [finding] = scan(f'TOKEN = "{GITHUB}"')
    assert GITHUB not in finding.message
    assert finding.message == f"GitHub token: {GITHUB[:4]}****{GITHUB[-3:]}"


def test_line_numbers():
    text = "import os\n\n\n" + f'TOKEN = "{GITHUB}"\n' + f'KEY = "{AWS_ID}"\n'
    assert [(f.line, f.rule_id) for f in scan(text)] == [(4, "ZTG-SEC-003"), (5, "ZTG-SEC-001")]


def test_a_value_is_reported_once_with_the_most_precise_rule():
    assert [f.rule_id for f in scan(f'api_key = "{ANTHROPIC}"')] == ["ZTG-SEC-012"]


def test_severities():
    by_id = {rule.rule_id: rule.severity for rule in RULES}
    assert by_id["ZTG-SEC-001"] is Severity.CRITICAL
    assert by_id["ZTG-SEC-021"] is Severity.MEDIUM  # below the default threshold
    assert all(rule.cwe.startswith("CWE-") and rule.fix_hint for rule in RULES)


# --- environment files ----------------------------------------------------------------------


@pytest.mark.parametrize(
    "name", [".env", ".env.local", ".env.production", "prod.env", ".env.example", ".ENV"]
)
def test_env_files_are_scanned(name):
    assert SecretsDetector().handles(Path(name))
    assert [f.rule_id for f in scan(f"GITHUB_TOKEN={GITHUB}\n", name)] == ["ZTG-SEC-003"]


@pytest.mark.parametrize(
    "line",
    [
        f"DB_PASSWORD={PASSWORD}",
        f'DB_PASSWORD="{PASSWORD}"',
        f"export DB_PASSWORD='{PASSWORD}'",
        f"  SESSION_SECRET = {PASSWORD}  # rotated monthly",
        f"DB_PASSWORD={PASSWORD}\r",
        f"SLACK_BOT_TOKEN={PASSWORD}",
    ],
)
def test_env_file_assignments_are_caught(line):
    assert [f.rule_id for f in scan(line, ".env")] == ["ZTG-SEC-022"]


@pytest.mark.parametrize(
    "line",
    [
        "DB_PASSWORD=",
        "DB_PASSWORD=changeme",
        "API_KEY=your-api-key-here",
        "API_KEY=<api key>",
        "DB_PASSWORD=${VAULT_DB_PASSWORD}",
        "TOKEN_URL=https://auth.example.com/token",
        "PASSWORD_MIN_LENGTH=12",
        "SECRET_NAME=Prod-Db-Secret-2",
        "DEBUG=true",
        f"# DB_PASSWORD={PASSWORD}  (old)",
    ],
)
def test_env_file_false_positives(line):
    assert scan(line, ".env") == []


def test_unquoted_rule_only_runs_in_env_files():
    assert scan(f"DB_PASSWORD={PASSWORD}", "deploy.sh") == []


@pytest.mark.parametrize(
    ("name", "hint_start"),
    [
        (".env", "make sure this file is in .gitignore"),
        (".env.production", "make sure this file is in .gitignore"),
        (".env.example", "this template gets committed"),
        ("settings.py", "read it from an environment variable"),
    ],
)
def test_fix_hint_fits_the_file(name, hint_start):
    [finding] = scan(f"GITHUB_TOKEN={GITHUB}\n", name)
    assert finding.fix_hint.startswith(hint_start)


def test_env_secret_is_masked():
    [finding] = scan(f"DB_PASSWORD={PASSWORD}\n", ".env")
    assert PASSWORD not in finding.message


def test_entropy():
    assert shannon_entropy("") == 0
    assert shannon_entropy("aaaa") == 0
    assert shannon_entropy("password") < 3.0
    assert shannon_entropy(rnd(40, 99)) > 4.5


def test_enabled_by_default():
    assert any(isinstance(d, SecretsDetector) for d in default_detectors())


def test_hook_reports_a_real_token_without_printing_it(tmp_path):
    path = tmp_path / "config.py"
    path.write_text(f'import os\nGITHUB_TOKEN = "{GITHUB}"\n', encoding="utf-8")
    payload = {"tool_name": "Write", "tool_input": {"file_path": str(path)}}
    stderr = io.BytesIO()
    code = main(
        stdin=io.BytesIO(json.dumps(payload).encode()),
        stderr=stderr,
        env={"CLAUDE_PROJECT_DIR": str(tmp_path)},
    )
    message = stderr.getvalue().decode()
    assert code == 2
    assert message.splitlines()[1] == (
        "config.py:2  ZTG-SEC-003 GitHub token (CWE-798)  "
        "read it from an environment variable or a secrets manager, and revoke this one"
    )
    assert GITHUB not in message


def test_hook_reports_a_secret_written_to_a_dotenv_file(tmp_path):
    path = tmp_path / ".env"
    path.write_text(f"DEBUG=true\nDB_PASSWORD={PASSWORD}\n", encoding="utf-8")
    payload = {"tool_name": "Write", "tool_input": {"file_path": str(path)}}
    stderr = io.BytesIO()
    code = main(
        stdin=io.BytesIO(json.dumps(payload).encode()),
        stderr=stderr,
        env={"CLAUDE_PROJECT_DIR": str(tmp_path)},
    )
    message = stderr.getvalue().decode()
    assert code == 2
    assert message.splitlines()[1].startswith(".env:2  ZTG-SEC-022 Secret in environment file")
    assert PASSWORD not in message


def test_hook_is_silent_on_clean_code(tmp_path):
    path = tmp_path / "config.py"
    path.write_text('import os\nGITHUB_TOKEN = os.environ["GITHUB_TOKEN"]\n', encoding="utf-8")
    payload = {"tool_name": "Write", "tool_input": {"file_path": str(path)}}
    stderr = io.BytesIO()
    code = main(
        stdin=io.BytesIO(json.dumps(payload).encode()),
        stderr=stderr,
        env={"CLAUDE_PROJECT_DIR": str(tmp_path)},
    )
    assert (code, stderr.getvalue()) == (0, b"")


# --- ZTG-SEC-023 and ZTG-SEC-024 secrets that anyone can guess (#137) -----------------------


def weak(code, name="app.py"):
    found = SecretsDetector().scan(SourceFile(Path(name), code))
    return [f.rule_id for f in found]


@pytest.mark.parametrize(
    ("code", "name"),
    [
        ('KEY = os.environ.get("JWT_SECRET", "dev")', "app.py"),
        ('KEY = os.getenv("SECRET_KEY", "changeme")', "app.py"),
        ('KEY = os.getenv("DB_PASSWORD") or "postgres"', "app.py"),
        ('KEY = env("DJANGO_SECRET_KEY", default="not so secret")', "app.py"),
        ("const key = process.env.JWT_SECRET || 'super-secret-dev-key-1';", "app.js"),
        ("const key = process.env['SESSION_SECRET'] ?? `keyboard cat`;", "app.ts"),
        ('const key = Deno.env.get("JWT_SECRET") ?? "dev";', "app.ts"),
        ('class Settings(BaseSettings):\n    secret_key: str = "changeme"', "app.py"),
        ('class S(BaseSettings):\n    db_password: SecretStr = SecretStr("postgres")', "app.py"),
        ("      POSTGRES_PASSWORD: ${POSTGRES_PASSWORD:-postgres}", "docker-compose.yml"),
    ],
)
def test_secret_with_a_fallback(code, name):
    assert weak(code + "\n", name) == ["ZTG-SEC-023"]


@pytest.mark.parametrize(
    ("code", "name"),
    [
        ('KEY = os.environ["JWT_SECRET"]', "app.py"),
        ('KEY = os.environ.get("JWT_SECRET", "")', "app.py"),
        ('LEVEL = os.environ.get("LOG_LEVEL", "info")', "app.py"),
        ("const port = process.env.PORT || '3000';", "app.js"),
        # The key of another service: a word here does not open anything.
        ('KEY = os.environ.get("OPENAI_API_KEY", "missing")', "app.py"),
        ("const id = process.env.GITHUB_CLIENT_SECRET || 'unset';", "app.js"),
        ('class Body(BaseModel):\n    secret_key: str = "changeme"', "app.py"),
        ("      TAG: ${TAG:-latest}", "docker-compose.yml"),
        ('KEY = os.environ.get("JWT_SECRET", "dev")', "tests/conftest.py"),
        ("      DB_PASSWORD: ${DB_PASSWORD:-postgres}", "docker-compose.dev.yml"),
    ],
)
def test_other_defaults_not_reported(code, name):
    assert weak(code + "\n", name) == []


@pytest.mark.parametrize(
    ("code", "name"),
    [
        ('DB_PASSWORD = "letmein"', "app.py"),
        ('connect(user="root", password="root")', "app.py"),
        ("const dbPassword: string = 'qwerty';", "app.ts"),
        ('password := "hunter2"', "main.go"),
        ('admin.password = "welcome"', "app.py"),
    ],
)
def test_simple_password(code, name):
    assert weak(code + "\n", name) == ["ZTG-SEC-024"]


@pytest.mark.parametrize(
    ("code", "name"),
    [
        ('PASSWORD = "password"', "app.py"),  # the name of a field
        ("const password = '#login-password';", "app.js"),  # the selector of a page
        ('password = "user_password"', "app.py"),
        ('password_hash = "letmein"', "app.py"),
        ('password = "your-password"', "app.py"),
        ('if password == "letmein":\n    pass', "app.py"),
        ('"password": "Contrasena"', "es.json"),
        ('<input password="letmein">', "index.html"),
        ('DB_PASSWORD = "letmein"', "tests/conftest.py"),
    ],
)
def test_other_values_are_not_passwords(code, name):
    assert weak(code + "\n", name) == []


# --- ZTG-SEC-025 and ZTG-SEC-026 secrets that reach the browser (#168) ----------------------


def browser(text, name):
    return [
        (f.rule_id, f.line) for f in scan(text, name) if f.rule_id in {"ZTG-SEC-025", "ZTG-SEC-026"}
    ]


@pytest.mark.parametrize(
    ("text", "name"),
    [
        ("NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY=abc", ".env.local"),
        ("VITE_OPENAI_API_KEY=abc", ".env"),
        ("export REACT_APP_STRIPE_SECRET_KEY=abc", ".env.production"),
        ("EXPO_PUBLIC_ANTHROPIC_API_KEY=", ".env.example"),
        ("PUBLIC_DATABASE_URL=postgres://db/app", "prod.env"),
        ("const key = import.meta.env.VITE_OPENAI_API_KEY;", "chat.ts"),
        ("const key = process.env.NEXT_PUBLIC_RESEND_API_KEY;", "mail.js"),
        ("const key = process.env.GATSBY_ADMIN_PASSWORD;", "login.jsx"),
        ("<script>const s = import.meta.env.PUBLIC_JWT_SECRET;</script>", "Login.svelte"),
        ("'use client';\nconst s = process.env.STRIPE_SECRET_KEY;", "pay.tsx"),
        ('// note\n"use client"\nconst k = process.env.OPENAI_API_KEY;', "chat.tsx"),
    ],
)
def test_server_secret_reaching_the_browser(text, name):
    assert [rule for rule, _ in browser(text + "\n", name)] == ["ZTG-SEC-025"]


@pytest.mark.parametrize(
    ("text", "name"),
    [
        ("NEXT_PUBLIC_SUPABASE_ANON_KEY=abc", ".env.local"),
        ("NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY=pk_live_abc", ".env"),
        ("NEXT_PUBLIC_FIREBASE_API_KEY=", ".env.example"),
        ("VITE_GOOGLE_MAPS_API_KEY=", ".env"),
        ("NEXT_PUBLIC_RECAPTCHA_SITE_KEY=abc", ".env"),
        ("NEXT_PUBLIC_GOOGLE_CLIENT_ID=abc", ".env"),
        ("NEXT_PUBLIC_PASSWORD_MIN_LENGTH=8", ".env"),
        ("NEXT_PUBLIC_POSTHOG_KEY=phc_abc", ".env"),
        ("STRIPE_SECRET_KEY=", ".env.example"),  # no public prefix: it stays on the server
        ("const s = process.env.STRIPE_SECRET_KEY;", "route.ts"),  # not a "use client" file
        ("const k = process.env.NEXT_PUBLIC_OPENAI_API_KEY;", "chat.py"),  # not browser code
        ("const k = process.env.NEXT_PUBLIC_OPENAI_API_KEY;", "tests/chat.test.ts"),
        ("'use client';\nconst u = process.env.NEXT_PUBLIC_SITE_URL;", "page.tsx"),
    ],
)
def test_values_that_may_reach_the_browser(text, name):
    assert browser(text + "\n", name) == []


def test_public_secret_is_reported_once_per_file():
    code = "const a = import.meta.env.VITE_OPENAI_API_KEY;\n" * 2
    found = [f for f in scan(code, "chat.ts") if f.rule_id == "ZTG-SEC-025"]
    assert [f.line for f in found] == [1]
    assert found[0].message == "Server secret in a public variable: VITE_OPENAI_API_KEY"


def test_supabase_key_is_judged_by_its_role():
    service = scan(f'const key = "{SUPABASE_SERVICE_ROLE}";\n', "db.ts")
    assert [f.rule_id for f in service] == ["ZTG-SEC-026"]
    assert service[0].severity is Severity.CRITICAL
    assert SUPABASE_SERVICE_ROLE not in service[0].message
    assert scan(f'const key = "{SUPABASE_ANON}";\n', "db.ts") == []
    assert [f.rule_id for f in scan(f'const t = "{JWT}";\n', "db.ts")] == ["ZTG-SEC-021"]


# --- ZTG-SEC-027 to ZTG-SEC-044 tokens of newer services (#167) -----------------------------

NEWER_TOKENS = {
    "ZTG-SEC-027": fakes.SUPABASE_SECRET,
    "ZTG-SEC-028": fakes.OPENROUTER,
    "ZTG-SEC-029": fakes.GROQ,
    "ZTG-SEC-030": fakes.XAI,
    "ZTG-SEC-031": fakes.PERPLEXITY,
    "ZTG-SEC-032": fakes.REPLICATE,
    "ZTG-SEC-033": fakes.DIGITALOCEAN,
    "ZTG-SEC-034": fakes.VERCEL,
    "ZTG-SEC-035": fakes.CLOUDFLARE,
    "ZTG-SEC-036": fakes.DOCKER_HUB,
    "ZTG-SEC-037": fakes.DATABRICKS,
    "ZTG-SEC-038": fakes.SHOPIFY,
    "ZTG-SEC-039": fakes.LINEAR,
    "ZTG-SEC-040": fakes.NOTION,
    "ZTG-SEC-041": fakes.SENTRY,
    "ZTG-SEC-042": fakes.GOOGLE_OAUTH,
    "ZTG-SEC-043": fakes.DISCORD_HOOK,
    "ZTG-SEC-044": fakes.STRIPE_WEBHOOK,
}
PLACES = [
    ("# key: {}\n", "seed.py"),
    ('Run `curl -H "Authorization: Bearer {}"`\n', "README.md"),
    ('{{"token": "{}"}}\n', "config.json"),
    ("TOKEN={}\n", ".env"),
]


@pytest.mark.parametrize("rule_id", sorted(NEWER_TOKENS))
@pytest.mark.parametrize(("place", "name"), PLACES)
def test_token_of_a_newer_service(rule_id, place, name):
    token = NEWER_TOKENS[rule_id]
    found = scan(place.format(token), name)
    assert [f.rule_id for f in found] == [rule_id]
    assert token not in found[0].message
    assert "and " in found[0].fix_hint  # says how to revoke it in that service


@pytest.mark.parametrize(
    "text",
    [
        "GROQ_API_KEY=gsk_your_key_here",
        "token = 'sb_secret_xxxxxxxxxxxxxxxxxxxxxxxx'",
        "key: sk-or-v1-<your key>",
        "REPLICATE_API_TOKEN=r8_...",
        "# Personal tokens start with dop_v1_",
        "export DATABRICKS_TOKEN=dapi<token>",
        "linear: lin_api_****************",
        "secret: whsec_test_secret",
        "https://discord.com/api/webhooks/{id}/{token}",
    ],
)
def test_templates_of_newer_tokens(text):
    assert scan(text + "\n", "README.md") == []
