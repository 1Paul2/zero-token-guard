"""Coverage of OWASP Top 10:2025 and CWE Top 25 (issue #39)."""

from pathlib import Path

from zero_token_guard.rules import OWASP_TOP_10, all_rules
from zero_token_guard.standards import (
    CHILDREN,
    CWE_TOP_25,
    OUT_OF_SCOPE,
    cwe_coverage,
    owasp_coverage,
)

ROOT = Path(__file__).resolve().parents[1]


def by_entry(items):
    return {item.entry: item for item in items}


def test_the_lists_are_complete():
    assert len(CWE_TOP_25) == 25
    assert len(OWASP_TOP_10) == 10
    assert set(OUT_OF_SCOPE) <= set(CWE_TOP_25) | set(OWASP_TOP_10)
    assert set(CHILDREN) <= set(CWE_TOP_25)


def test_children_count_for_their_parent():
    cwe = by_entry(cwe_coverage())
    assert {r.cwe for r in cwe["CWE-94"].rules} == {"CWE-95"}  # eval injection
    assert {r.cwe for r in cwe["CWE-77"].rules} == {"CWE-78"}
    assert cwe["CWE-89"].status == "covered"


def test_a_covered_entry_is_never_called_out_of_scope():
    for item in owasp_coverage() + cwe_coverage():
        assert not (item.rules and item.out_of_scope), item.entry


def test_every_entry_is_covered_or_out_of_scope():
    # Issues #46 and #47: a new entry in either list needs a rule or a reason.
    for item in owasp_coverage() + cwe_coverage():
        assert item.status != "not yet", item.entry


def test_every_rule_counts_somewhere_in_owasp():
    counted = {r.rule_id for item in owasp_coverage() for r in item.rules}
    assert counted == {r.rule_id for r in all_rules()}


def test_the_readme_table_shows_every_entry():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    block = readme.split("<!-- coverage:start", 1)[1].split("<!-- coverage:end -->", 1)[0]
    for entry in [*OWASP_TOP_10, *CWE_TOP_25]:
        assert f" {entry} " in block, entry
