"""Pages generated from the rule registry (#38) never get out of date."""

import importlib.util
from pathlib import Path

from zero_token_guard.rules import all_rules

ROOT = Path(__file__).resolve().parents[1]


def generator():
    spec = importlib.util.spec_from_file_location(
        "generate_docs", ROOT / "scripts" / "generate_docs.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_generated_pages_are_up_to_date(capsys):
    assert generator().main(["--check"]) == 0, capsys.readouterr().out


def test_every_rule_is_on_the_rules_page():
    page = (ROOT / "docs" / "rules.md").read_text(encoding="utf-8")
    for rule in all_rules():
        assert f"### {rule.rule_id} {rule.title}" in page
        assert rule.cwe_url in page and rule.owasp_url in page


def test_every_rule_shows_a_vulnerable_example():
    page = (ROOT / "docs" / "rules.md").read_text(encoding="utf-8")
    sections = page.split("\n### ")[1:]
    assert len(sections) == len(all_rules())
    assert all("**Vulnerable example**" in section for section in sections)


def test_no_complete_token_in_the_docs():
    """Examples keep their placeholders: the repository never holds a complete token."""
    from fakes import FAKES

    page = (ROOT / "docs" / "rules.md").read_text(encoding="utf-8")
    assert not [name for name, value in FAKES.items() if value in page]
