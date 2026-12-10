"""The corpus (issue #178): what the tool finds must not get worse, and known gaps stay honest."""

import importlib.util
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def _load():
    spec = importlib.util.spec_from_file_location(
        "measure_corpus", ROOT / "scripts" / "measure_corpus.py"
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # dataclasses look their module up
    spec.loader.exec_module(module)
    return module


corpus = _load()
CASES = corpus.load_cases()


def labels(case):
    return case.label


@pytest.mark.parametrize("case", [c for c in CASES if c.gap is None], ids=labels)
def test_vulnerable_program_is_found(case):
    assert corpus.is_found(case), f"{case.label}: not reported any more"


@pytest.mark.parametrize("case", [c for c in CASES if c.gap is not None], ids=labels)
def test_known_gap_is_still_a_gap(case):
    assert not corpus.is_found(case), f"{case.label}: found now, remove `gap = {case.gap}`"


@pytest.mark.parametrize("case", CASES, ids=labels)
def test_safe_program_is_not_reported(case):
    assert corpus.false_reports(case) == []


def test_every_case_is_complete():
    assert len({case.label for case in CASES}) == len(CASES), "two cases share a name"
    for case in CASES:
        assert case.cwe in corpus.CWE_NAMES, f"{case.label}: add its name to OTHER_CWES"
        assert case.vulnerable.strip() and case.safe.strip()


def test_page_shows_the_gaps():
    case = corpus.Case("Python", "CWE-95", "odd name", "a.py", "x = 1\n", "x = 1\n", gap=7)
    page = corpus.detection_page(corpus.measure([case]))
    assert "**0 of the 1 vulnerable programs** and **0 of the 1 safe ones**" in page
    assert re.search(r"CWE-95.*0 of 1 \| odd name \(\[#7\]", page)


def test_safe_code_that_is_reported_is_counted():
    case = corpus.Case("Python", "CWE-95", "wrong", "a.py", "eval(x)\n", "eval(y)\n")
    (row,) = corpus.measure([case])
    assert row.found == (case,) and row.wrong == 1
    assert corpus.false_reports(case) == ["ZTG-PY-002 line 1"]
