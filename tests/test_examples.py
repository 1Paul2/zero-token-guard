"""The files in examples/ (issue #33): each one reports exactly what its comments say."""

import io
import re
from pathlib import Path

from zero_token_guard.config import Config
from zero_token_guard.scan import EXIT_FINDINGS, run_scan

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"
EXPECTED = re.compile(r"expected:\s*(ZTG-[A-Z]+-\d{3})")
FINDING = re.compile(r"^(?P<file>[^:]+):(?P<line>\d+)\s+\[\w+\]\s+(?P<rule>ZTG-[A-Z]+-\d{3})")


def expected_findings():
    found = set()
    for path in sorted(EXAMPLES.iterdir()):
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            for rule in EXPECTED.findall(line):
                found.add((f"examples/{path.name}", number, rule))
    return found


def test_every_example_file_has_an_expected_finding():
    files = {name for name, _, _ in expected_findings()}
    assert files == {f"examples/{p.name}" for p in EXAMPLES.iterdir() if p.name != "README.md"}


def test_scan_reports_exactly_the_expected_findings():
    out = io.StringIO()
    code = run_scan(["examples"], out=out, err=io.StringIO(), cwd=ROOT, env={}, config=Config())
    assert code == EXIT_FINDINGS
    reported = {
        (m["file"], int(m["line"]), m["rule"])
        for m in map(FINDING.match, out.getvalue().splitlines()[1:])
        if m
    }
    assert reported == expected_findings()
