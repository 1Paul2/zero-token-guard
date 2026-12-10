"""Personal data detector (issue #16). Examples per rule live in tests/rules/ (#21)."""

import io
import json
from pathlib import Path

import pytest

from fakes import CARD_DIGITS, CARD_NUMBER, CEDULA, CPF, DNI, PERSONAL_EMAIL, PHONE
from zero_token_guard.detectors import PersonalDataDetector, SourceFile, default_detectors
from zero_token_guard.detectors.personal_data import cpf_valid, dni_valid, luhn_valid
from zero_token_guard.hook import main


def scan(text, name="app.py", allowlist=()):
    return PersonalDataDetector(allowlist).scan(SourceFile(Path(name), text))


def ids(text, name="app.py", allowlist=()):
    return [finding.rule_id for finding in scan(text, name, allowlist)]


def test_enabled_by_default():
    assert any(isinstance(d, PersonalDataDetector) for d in default_detectors())


# --- emails ---------------------------------------------------------------------------------


def test_personal_email_in_code_is_caught():
    assert ids(f'OWNER = "{PERSONAL_EMAIL}"') == ["ZTG-PII-001"]


@pytest.mark.parametrize(
    "address",
    [
        "user@example.com",  # required by the issue
        "123+name@users.noreply.github.com",  # required by the issue
        "jane@sub.example.org",
        "noreply@shop.io",
        "no-reply@shop.io",
        "do-not-reply@shop.io",
        "support@shop.io",
        "security+reports@shop.io",
        "python-dev@python.org",
        "john.doe@gmail.com",
        "someone@corp.test",
        "admin@localhost",
        "dev@service.internal",
        "logo@2x.png",
        "bundle@1.0.js",
    ],
)
def test_public_or_placeholder_addresses_are_allowed(address):
    assert ids(f'CONTACT = "{address}"') == []


@pytest.mark.parametrize(
    "line",
    [
        f'__author__ = "Maria Gonzalez <{PERSONAL_EMAIL}>"',
        f"# Written by Maria Gonzalez ({PERSONAL_EMAIL})",
        f"# {PERSONAL_EMAIL}",
        f"x = 1  # thanks, {PERSONAL_EMAIL}",
        f"// Maria Gonzalez <{PERSONAL_EMAIL}> added this",
        f"Copyright 2026 Maria Gonzalez <{PERSONAL_EMAIL}>",
        f">>> send_to('{PERSONAL_EMAIL}')",
    ],
)
def test_credits_comments_and_doctests_are_skipped(line):
    assert ids(line) == []


def test_multi_line_author_tuple_is_skipped():
    text = (
        f'__author__ = (\n    "Ana <ana.mora.77@gmail.com>",\n    "Maria <{PERSONAL_EMAIL}>",\n)\n'
    )
    assert ids(text) == []


def test_markdown_heading_is_not_a_comment():
    assert ids(f"# Contact me at {PERSONAL_EMAIL}\n", "README.md") == ["ZTG-PII-001"]


def test_user_allowlist_by_address_or_domain():
    assert ids(f'TO = "{PERSONAL_EMAIL}"', allowlist=[PERSONAL_EMAIL.upper()]) == []
    assert ids(f'TO = "{PERSONAL_EMAIL}"', allowlist=["gmail.com"]) == []
    assert ids(f'TO = "{PERSONAL_EMAIL}"', allowlist=["outlook.com"]) == ["ZTG-PII-001"]


@pytest.mark.parametrize("name", ["AUTHORS", "AUTHORS.md", "LICENSE", ".mailmap", "PKG-INFO"])
def test_files_that_list_people_are_skipped(name):
    assert not PersonalDataDetector().handles(Path(name))


def test_regular_files_are_handled():
    assert PersonalDataDetector().handles(Path("settings.py"))


# --- numbers --------------------------------------------------------------------------------


def test_checksums():
    assert luhn_valid(CARD_DIGITS) and not luhn_valid(
        CARD_DIGITS[:-1] + "0" * (CARD_DIGITS[-1] != "0")
    )
    assert dni_valid(DNI) and not dni_valid("12345678A")
    assert cpf_valid(CPF) and not cpf_valid("529.982.247-26")


@pytest.mark.parametrize(
    "value",
    [CARD_NUMBER, CARD_DIGITS, CARD_NUMBER.replace(" ", "-")],
)
def test_card_formats(value):
    assert ids(f'card = "{value}"') == ["ZTG-PII-002"]


@pytest.mark.parametrize(
    "line",
    [
        'card = "4242 4242 4242 4242"',  # Stripe test card
        'card = "4111-1111-1111-1111"',  # classic test card
        'card = "4000 0000 0000 0000"',  # fails the Luhn check... and is repeated digits
        "order_id = 1234567890123456",
        f'mixed = "{CARD_NUMBER[:9]}-{CARD_NUMBER[10:]}"',  # mixed separators
        "ratio = 0.4539148803436467",
    ],
)
def test_card_lookalikes_are_not_flagged(line):
    assert ids(line) == []


def test_dni_and_cpf():
    assert ids(f'dni = "{DNI}"') == ["ZTG-PII-004"]
    assert ids(f'cpf = "{CPF}"') == ["ZTG-PII-005"]


def test_cedula_needs_context():
    assert ids(f'cedula = "{CEDULA}"') == ["ZTG-PII-006"]
    assert ids(f'ticket = "{CEDULA}"') == []


def test_phone_is_medium_and_needs_a_country_code():
    [finding] = scan(f'phone = "{PHONE}"')
    assert (finding.rule_id, str(finding.severity)) == ("ZTG-PII-007", "medium")
    assert ids('phone = "8765 4321"') == []
    assert ids('phone = "+1 202 555 0123"') == []  # fictional range


# --- output ---------------------------------------------------------------------------------


def test_values_are_masked():
    for text in (f'a = "{PERSONAL_EMAIL}"', f'b = "{CARD_NUMBER}"', f'c = "{DNI}"'):
        [finding] = scan(text)
        assert "****" in finding.message
        assert PERSONAL_EMAIL not in finding.message and CARD_DIGITS not in finding.message


def test_metadata_comes_from_the_registry():
    [finding] = scan(f'a = "{PERSONAL_EMAIL}"')
    assert (finding.cwe, finding.title) == ("CWE-359", "Personal email address")


def test_hook_reports_personal_data_without_printing_it(tmp_path):
    path = tmp_path / "settings.py"
    path.write_text(f'ADMIN_EMAIL = "{PERSONAL_EMAIL}"\n', encoding="utf-8")
    payload = {"tool_name": "Write", "tool_input": {"file_path": str(path)}}
    stderr = io.BytesIO()
    code = main(
        stdin=io.BytesIO(json.dumps(payload).encode()),
        stderr=stderr,
        env={"CLAUDE_PROJECT_DIR": str(tmp_path)},
    )
    message = stderr.getvalue().decode()
    assert code == 2
    assert message.splitlines()[1].startswith("settings.py:1  ZTG-PII-001 Personal email address")
    assert PERSONAL_EMAIL not in message


# --- decorators inside a string -------------------------------------------------------------


@pytest.mark.parametrize("decorator", ["@app.get", "@app.route", "@router.post"])
def test_decorator_after_a_line_break_is_not_an_email(decorator):
    assert scan(f"code = 'app = FastAPI()\\n\\n{decorator}(1)'\n") == []


def test_email_after_a_line_break_is_still_found():
    email = "ana.mora" + "@" + "gmail.com"
    assert [f.rule_id for f in scan(f"text = 'Write to:\\n{email}'\n")] == ["ZTG-PII-001"]
    assert [f.rule_id for f in scan(f"user = r'OFFICE\\{email}'\n")] == ["ZTG-PII-001"]
