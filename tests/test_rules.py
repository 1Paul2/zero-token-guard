"""Rule metadata (issue #20): every rule explains itself the same way, from one registry."""

import dataclasses
from pathlib import Path

import pytest

from zero_token_guard.detectors import default_detectors
from zero_token_guard.findings import Severity
from zero_token_guard.rules import (
    OWASP_BY_CWE,
    OWASP_TOP_10,
    Rule,
    all_rules,
    get_rule,
    register,
    rules_markdown,
)

COMPLETE = Rule(
    rule_id="ZTG-TEST-001",
    title="Test rule",
    severity=Severity.HIGH,
    cwe="CWE-89",
    owasp="A05",
    fix_hint="use parameterized queries",
    cheat_sheet="SQL_Injection_Prevention_Cheat_Sheet",
    detector="test",
)


def test_there_are_rules():
    assert len(all_rules()) >= 22


@pytest.mark.parametrize("rule", all_rules(), ids=lambda rule: rule.rule_id)
def test_every_rule_has_every_field(rule):
    assert rule.problems() == []


def test_every_rule_belongs_to_an_enabled_detector():
    names = {detector.name for detector in default_detectors()}
    assert {rule.detector for rule in all_rules()} <= names


def test_rule_ids_are_sorted_and_unique():
    ids = [rule.rule_id for rule in all_rules()]
    assert ids == sorted(set(ids))


# --- the completeness check itself ----------------------------------------------------------


def test_a_complete_rule_has_no_problems():
    assert COMPLETE.problems() == []


@pytest.mark.parametrize(
    ("change", "problem"),
    [
        ({"rule_id": "PY-1"}, "rule_id must look like ZTG-XX-001"),
        ({"title": ""}, "title is empty"),
        ({"fix_hint": "  "}, "fix_hint is empty"),
        ({"fix_hint": "line one\nline two"}, "fix_hint must be one line"),
        ({"detector": ""}, "detector is empty"),
        ({"severity": "high"}, "severity must be a Severity"),
        ({"cwe": "89"}, "cwe must look like CWE-89"),
        ({"cwe": ""}, "cwe must look like CWE-89"),
        ({"owasp": "A11"}, "owasp must be an OWASP Top 10:2025 ID such as A05"),
        ({"owasp": "A03"}, "CWE-89 belongs to A05 in the OWASP Top 10"),
        ({"cheat_sheet": ""}, "cheat_sheet must be an OWASP Cheat Sheet page name"),
        ({"cheat_sheet": "https://x.org"}, "cheat_sheet must be an OWASP Cheat Sheet page name"),
    ],
)  # fmt: skip
def test_a_missing_or_wrong_field_is_reported(change, problem):
    assert dataclasses.replace(COMPLETE, **change).problems() == [problem]


def test_cheat_sheet_names_may_have_hyphens():
    name = "Cross-Site_Request_Forgery_Prevention_Cheat_Sheet"
    assert (
        dataclasses.replace(COMPLETE, cheat_sheet=name, cwe="CWE-352", owasp="A01").problems() == []
    )


def test_cwe_mapping_uses_known_categories():
    assert set(OWASP_BY_CWE.values()) <= set(OWASP_TOP_10)


# --- registry -------------------------------------------------------------------------------


def test_duplicate_ids_are_rejected():
    rule = get_rule("ZTG-SEC-001")
    with pytest.raises(ValueError, match="duplicate rule ID ZTG-SEC-001"):
        register(dataclasses.replace(rule, title="Something else"))
    assert register(rule) is rule  # registering the same rule again is harmless


def test_links():
    rule = get_rule("ZTG-SEC-001")
    assert rule.cwe_url == "https://cwe.mitre.org/data/definitions/798.html"
    assert rule.owasp_label == "A07:2025 Authentication Failures"
    assert rule.owasp_url == "https://owasp.org/Top10/2025/A07_2025-Authentication_Failures/"
    assert rule.cheat_sheet_url == (
        "https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html"
    )


def test_finding_is_built_from_the_rule():
    finding = COMPLETE.finding(Path("db.py"), 3)
    assert (finding.rule_id, finding.title, finding.severity, finding.cwe, finding.fix_hint) == (
        "ZTG-TEST-001",
        "Test rule",
        Severity.HIGH,
        "CWE-89",
        "use parameterized queries",
    )
    assert COMPLETE.finding(Path("db.py"), 3, fix_hint="other").fix_hint == "other"


# --- generated docs (#38, #39) --------------------------------------------------------------


def test_markdown_table_has_one_row_per_rule():
    table = rules_markdown()
    rows = table.splitlines()[2:]
    assert len(rows) == len(all_rules())
    [row] = [row for row in rows if row.startswith("| ZTG-SEC-001 |")]
    assert row.startswith("| ZTG-SEC-001 | AWS access key ID | critical | [CWE-798](")
    assert "[A07:2025 Authentication Failures](" in row


@pytest.mark.parametrize(
    ("owasp", "page"),
    [
        ("A08", "A08_2025-Software_or_Data_Integrity_Failures"),
        ("A09", "A09_2025-Security_Logging_and_Alerting_Failures"),
    ],
)
def test_owasp_pages_follow_the_official_names(owasp, page):
    rule = dataclasses.replace(COMPLETE, owasp=owasp, cwe="CWE-1")
    assert rule.owasp_url == f"https://owasp.org/Top10/2025/{page}/"
