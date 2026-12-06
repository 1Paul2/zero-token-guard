"""Secrets detector (issue #15): one vulnerable and one safe example per rule.

Fake tokens are assembled at runtime from pieces, so this file never contains a complete
token. That keeps the repository free of anything secret scanners (including GitHub push
protection) would flag.
"""

import io
import json
import random
import string
from pathlib import Path

import pytest

from zero_token_guard.detectors import SecretsDetector, SourceFile, default_detectors
from zero_token_guard.detectors.secrets import RULES, shannon_entropy
from zero_token_guard.findings import Severity
from zero_token_guard.hook import main

ALNUM = string.ascii_letters + string.digits
B64 = ALNUM + "+/"


def rnd(n, seed, alphabet=ALNUM):
    """Deterministic random-looking characters (same output on every run)."""
    rng = random.Random(seed)
    return "".join(rng.choice(alphabet) for _ in range(n))


def joined(*parts):
    return "".join(parts)


AWS_ID = joined("AK", "IA", rnd(16, 1, string.ascii_uppercase + string.digits))
AWS_SECRET = rnd(40, 2, B64)
GITHUB = joined("gh", "p_", rnd(36, 3))
GITHUB_PAT = joined("github", "_pat_", rnd(82, 4, ALNUM + "_"))
GITLAB = joined("gl", "pat-", rnd(20, 5))
STRIPE = joined("sk", "_live_", rnd(24, 6))
GOOGLE = joined("AI", "za", rnd(35, 7))
SLACK = joined("xo", "xb-", rnd(11, 8, string.digits), "-", rnd(24, 9))
UPPER = string.ascii_uppercase
SLACK_HOOK = joined(
    "https://hooks.slack", ".com/services/T", rnd(9, 10, UPPER), "/B", rnd(9, 11, UPPER), "/"
) + rnd(24, 12)
PRIVATE_KEY = joined(
    "-----BEGIN RSA ", "PRIVATE KEY-----\n", rnd(64, 13, B64), "\n", rnd(64, 14, B64)
)
OPENAI = joined("sk", "-proj-", rnd(48, 15))
ANTHROPIC = joined("sk", "-ant-api03-", rnd(40, 16))
SENDGRID = joined("S", "G.", rnd(22, 17), ".", rnd(43, 18))
NPM = joined("np", "m_", rnd(36, 19))
PYPI = joined("pypi-AgEI", "cHlwaS5vcmc", rnd(60, 20))
HUGGINGFACE = joined("h", "f_", rnd(34, 21))
TELEGRAM = joined(rnd(9, 22, "123456789"), ":A", "A", rnd(33, 23))
AZURE = joined("Account", "Key=", rnd(86, 24, B64), "==")
JWT = joined("ey", "J", rnd(20, 25), ".ey", "J", rnd(30, 26), ".", rnd(30, 27))
DB_PASSWORD = "Xk9#mP2vLq"  # ztg-ignore: ZTG-SEC-020
PASSWORD = "Tr0ub4dor&3xK"  # ztg-ignore: ZTG-SEC-020


def scan(text, name="app.py"):
    return SecretsDetector().scan(SourceFile(Path(name), text))


CASES = {
    "ZTG-SEC-001": (f'AWS_ACCESS_KEY_ID = "{AWS_ID}"', 'key_id = os.environ["AWS_ACCESS_KEY_ID"]'),
    "ZTG-SEC-002": (
        f'aws_secret_access_key = "{AWS_SECRET}"',
        'aws_secret_access_key = os.getenv("AWS_SECRET_ACCESS_KEY")',
    ),
    "ZTG-SEC-003": (f'TOKEN = "{GITHUB}"', 'TOKEN_PREFIX = "ghp_"'),
    "ZTG-SEC-004": (f'TOKEN = "{GITHUB_PAT}"', 'prefix = "github_pat_"'),
    "ZTG-SEC-005": (f"token: {GITLAB}", 'prefix = "glpat-"'),
    "ZTG-SEC-006": (f"stripe.api_key = '{STRIPE}'", "stripe.api_key = process.env.STRIPE_KEY"),
    "ZTG-SEC-007": (f'const key = "{GOOGLE}";', 'const key = "AIza";'),
    "ZTG-SEC-008": (f'SLACK_TOKEN = "{SLACK}"', 'SLACK_TOKEN = "xoxb-your-token-here"'),
    "ZTG-SEC-009": (f'WEBHOOK = "{SLACK_HOOK}"', 'BASE = "https://hooks.slack.com/services/"'),
    "ZTG-SEC-010": (
        f'KEY = """{PRIVATE_KEY}"""',
        'if line.startswith("-----BEGIN RSA PRIVATE KEY-----"):',
    ),
    "ZTG-SEC-011": (
        f'client = OpenAI(api_key="{OPENAI}")',
        "client = OpenAI()  # uses OPENAI_API_KEY",
    ),
    "ZTG-SEC-012": (
        f'client = Anthropic(api_key="{ANTHROPIC}")',
        'client = Anthropic(api_key=os.environ["ANTHROPIC_API_KEY"])',
    ),
    "ZTG-SEC-013": (f'SENDGRID = "{SENDGRID}"', 'SENDGRID = "SG.xxxxxxxxxxxxxxxx"'),
    "ZTG-SEC-014": (f"//registry.npmjs.org/:_authToken={NPM}", "npm_config_registry=https://x"),
    "ZTG-SEC-015": (f"password = {PYPI}", "username = __token__"),
    "ZTG-SEC-016": (f'HF_TOKEN = "{HUGGINGFACE}"', "from huggingface_hub import hf_hub_download"),
    "ZTG-SEC-017": (f'BOT = "{TELEGRAM}"', 'started_at = "12:30:45"'),
    "ZTG-SEC-018": (
        f'CONN = "DefaultEndpointsProtocol=https;AccountName=acct;{AZURE}"',
        'CONN = os.environ["AZURE_STORAGE_CONNECTION_STRING"]',
    ),
    "ZTG-SEC-019": (
        f'DATABASE_URL = "postgres://admin:{DB_PASSWORD}@db.internal:5432/app"',
        'DATABASE_URL = "postgres://user:password@localhost/app"',
    ),
    "ZTG-SEC-020": (f'DB_PASSWORD = "{PASSWORD}"', 'DB_PASSWORD = os.environ["DB_PASSWORD"]'),
    "ZTG-SEC-021": (f'AUTH = "Bearer {JWT}"', 'prefix = "eyJ"'),
    "ZTG-SEC-022": (f"DB_PASSWORD={PASSWORD}", "DB_PASSWORD=changeme"),
}

#: File each example is scanned as (default: app.py).
CASE_FILES = {"ZTG-SEC-022": ".env"}


def test_every_rule_has_examples():
    assert sorted(CASES) == sorted(rule.rule_id for rule in RULES)


@pytest.mark.parametrize("rule_id", sorted(CASES))
def test_vulnerable_example_is_caught(rule_id):
    vulnerable, _ = CASES[rule_id]
    assert [f.rule_id for f in scan(vulnerable, CASE_FILES.get(rule_id, "app.py"))] == [rule_id]


@pytest.mark.parametrize("rule_id", sorted(CASES))
def test_safe_example_is_not_flagged(rule_id):
    _, safe = CASES[rule_id]
    assert scan(safe, CASE_FILES.get(rule_id, "app.py")) == []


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
