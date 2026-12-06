"""Compact message formatter (issue #9)."""

from pathlib import Path

import pytest

from zero_token_guard.findings import Finding, Severity
from zero_token_guard.formatter import display_path, format_finding, format_findings

ROOT = Path("project").absolute()


def finding(
    rel="app.py",
    line=1,
    severity=Severity.HIGH,
    rule_id="ZTG-PY-001",
    title="SQL injection",
    cwe="CWE-89",
    fix_hint="use parameterized queries",
    message="query built with an f-string",
):
    return Finding(ROOT / rel, line, rule_id, title, severity, message, fix_hint, cwe)


def test_no_findings_gives_an_empty_message():
    assert format_findings([], ROOT) == ""


def test_single_finding_format():
    text = format_findings([finding("src/db.py", 42)], ROOT)
    assert text == (
        "zero-token-guard found 1 problem:\n"
        "src/db.py:42  ZTG-PY-001 SQL injection (CWE-89)  use parameterized queries\n"
    )


def test_finding_without_cwe_or_hint():
    assert (
        format_finding(finding(cwe=None, fix_hint=""), ROOT) == "app.py:1  ZTG-PY-001 SQL injection"
    )


def test_sorted_by_severity_then_file_then_line():
    findings = [
        finding("b.py", 3, Severity.MEDIUM, "R-MED"),
        finding("b.py", 9, Severity.CRITICAL, "R-CRIT"),
        finding("a.py", 5, Severity.HIGH, "R-HIGH-A5"),
        finding("b.py", 1, Severity.HIGH, "R-HIGH-B1"),
        finding("a.py", 2, Severity.HIGH, "R-HIGH-A2"),
    ]
    lines = format_findings(findings, ROOT).splitlines()[1:]
    assert [line.split()[1] for line in lines] == [
        "R-CRIT",
        "R-HIGH-A2",
        "R-HIGH-A5",
        "R-HIGH-B1",
        "R-MED",
    ]


def test_at_most_5_findings_then_n_more():
    text = format_findings([finding(line=n) for n in range(1, 9)], ROOT)
    lines = text.splitlines()
    assert lines[0] == "zero-token-guard found 8 problems:"
    assert len(lines) == 1 + 5 + 1
    assert lines[-1] == "+3 more"
    assert [line.split(":")[1].split()[0] for line in lines[1:6]] == ["1", "2", "3", "4", "5"]


def test_exactly_the_limit_has_no_more_line():
    lines = format_findings([finding(line=n) for n in range(1, 6)], ROOT).splitlines()
    assert len(lines) == 6
    assert "more" not in lines[-1]


@pytest.mark.parametrize(("limit", "shown"), [(1, 1), (2, 2), (10, 3), (0, 1)])
def test_limit_is_configurable(limit, shown):
    lines = format_findings([finding(line=n) for n in range(1, 4)], ROOT, limit=limit).splitlines()
    assert len([line for line in lines if line.startswith("app.py:")]) == shown


def test_paths_are_relative_with_forward_slashes():
    assert display_path(ROOT / "src" / "sub" / "db.py", ROOT) == "src/sub/db.py"


def test_paths_outside_the_project_stay_absolute():
    outside = Path("elsewhere").absolute() / "x.py"
    assert display_path(outside, ROOT) == outside.as_posix()
    assert display_path(outside, None) == outside.as_posix()


def test_the_message_never_includes_the_matched_text():
    secret = "AKIAIOSFODNN7EXAMPLE"
    leaky = finding(
        rule_id="ZTG-SEC-001",
        title="AWS access key",
        cwe="CWE-798",
        fix_hint="read the key from an environment variable",
        message=f"found {secret}",
    )
    text = format_findings([leaky], ROOT)
    assert secret not in text
    assert "AWS access key" in text


def test_newlines_in_rule_text_cannot_break_the_format():
    tricky = finding(title="multi\nline", fix_hint="fix\n\nthis")
    assert format_finding(tricky, ROOT) == "app.py:1  ZTG-PY-001 multi line (CWE-89)  fix this"
