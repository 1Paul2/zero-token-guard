"""The CLAUDE.md security snippet (issue #31)."""

import tomllib
from pathlib import Path

from zero_token_guard.detectors import SourceFile, default_detectors
from zero_token_guard.snippet import SNIPPET_FILE, snippet

ROOT = Path(__file__).resolve().parents[1]


def test_it_stays_at_about_20_lines():
    lines = snippet().splitlines()
    assert 15 <= len(lines) <= 22
    assert snippet().endswith("\n") and not snippet().endswith("\n\n")


def test_concrete_rules_only():
    """The OpenSSF guide notes that persona prompts do not help; every rule is a bullet."""
    text = snippet().casefold()
    assert "act as" not in text and "you are an expert" not in text
    rules = [line for line in snippet().splitlines() if line.startswith("- ")]
    assert len(rules) >= 12


def test_it_covers_what_the_hook_checks():
    text = snippet().casefold()
    for topic in [
        "secret",
        "personal data",
        "sql",
        "eval",
        "html",
        "tls",
        "pickle",
        "debug",
        "dependencies",
        "ztg-ignore",
    ]:
        assert topic in text, topic


def test_it_never_triggers_the_guard_itself():
    """Users put it in CLAUDE.md, which the hook scans like any other file."""
    source = SourceFile(Path("CLAUDE.md"), snippet())
    found = [f for d in default_detectors() if d.handles(source.path) for f in d.scan(source)]
    assert found == []


def test_attribution_in_notice():
    notice = (ROOT / "NOTICE").read_text(encoding="utf-8")
    assert "Security-Focused Guide for AI Code Assistant Instructions" in notice
    assert "CC BY 4.0" in notice and SNIPPET_FILE in notice


def test_it_ships_inside_the_package():
    config = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert SNIPPET_FILE in config["tool"]["setuptools"]["package-data"]["zero_token_guard"]
