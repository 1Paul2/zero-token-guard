"""Rule test suite (issue #21): every rule is run on its own examples.

Layout: `tests/rules/<RULE-ID>/vulnerable*.<ext>` and `safe*.<ext>` (see tests/rules/README.md).
- Every vulnerable file must be reported by its rule.
- Every safe file must produce no finding at all, from any rule and at any severity: a
  security tool that complains about safe code gets uninstalled.
- Every registered rule needs at least one of each, so adding a rule without examples fails.
"""

from pathlib import Path

import pytest

from fakes import expand
from zero_token_guard.detectors import SourceFile, default_detectors
from zero_token_guard.rules import all_rules

EXAMPLES = Path(__file__).parent / "rules"


def examples(kind):
    """(rule ID, file) for every example of `kind` ("vulnerable" or "safe")."""
    return [
        pytest.param(folder.name, path, id=f"{folder.name}/{path.name}")
        for folder in sorted(EXAMPLES.iterdir())
        if folder.is_dir()
        for path in sorted(folder.glob(f"{kind}*"))
    ]


# Correccion - Poll: a "+" after the "@" stands for a folder separator (#157)
def scanned_name(path):
    """`vulnerable@package.json` is scanned as `package.json`, and
    `vulnerable@.github+workflows+ci.yml` as `.github/workflows/ci.yml`; other files by their
    name."""
    return path.name.split("@", 1)[1].replace("+", "/") if "@" in path.name else path.name


def scan(path):
    """Run every enabled detector on the example, as if it were a file named like it."""
    source = SourceFile(Path(scanned_name(path)), expand(path.read_text(encoding="utf-8")))
    findings = []
    for detector in default_detectors():
        if detector.handles(source.path):
            findings.extend(detector.scan(source))
    return findings


@pytest.mark.parametrize("rule", all_rules(), ids=lambda rule: rule.rule_id)
def test_every_rule_has_examples(rule):
    folder = EXAMPLES / rule.rule_id
    assert list(folder.glob("vulnerable*")), f"add {folder}/vulnerable.<ext>"
    assert list(folder.glob("safe*")), f"add {folder}/safe.<ext>"


def test_every_example_folder_belongs_to_a_rule():
    rule_ids = {rule.rule_id for rule in all_rules()}
    folders = {folder.name for folder in EXAMPLES.iterdir() if folder.is_dir()}
    assert folders <= rule_ids


@pytest.mark.parametrize(("rule_id", "path"), examples("vulnerable"))
def test_vulnerable_example_is_caught(rule_id, path):
    assert rule_id in {finding.rule_id for finding in scan(path)}


@pytest.mark.parametrize(("rule_id", "path"), examples("safe"))
def test_safe_example_is_not_flagged(rule_id, path):
    assert [(f.rule_id, f.line) for f in scan(path)] == []
