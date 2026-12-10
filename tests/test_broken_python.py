"""Python files with a syntax error are checked except for the broken part (issue #194)."""

import ast
import io
import sys
from pathlib import Path

import pytest

from zero_token_guard.detectors.base import SourceFile
from zero_token_guard.detectors.python.detector import PythonRulesDetector
from zero_token_guard.detectors.python.partial import MAX_ATTEMPTS
from zero_token_guard.runner import scan_file
from zero_token_guard.scan import EXIT_CLEAN, EXIT_FINDINGS, run_scan

SQL = "def find(cur, name):\n    cur.execute(f\"SELECT * FROM t WHERE n = '{name}'\")\n"


def rules(code):
    source = SourceFile(Path("app.py"), code)
    found = [(f.line, f.rule_id) for f in PythonRulesDetector().scan(source)]
    return found, source.broken_line


def scan(root, *paths):
    out, err = io.StringIO(), io.StringIO()
    code = run_scan(list(paths), out=out, err=err, cwd=root, env={})
    return code, out.getvalue(), err.getvalue()


@pytest.mark.parametrize(
    "broken",
    [
        "def broken(:\n",
        "def broken(:\n    return 1\n",
        "def broken():\n",
        "value = (\n",
        "value = [1, 2\nother = 3\n",
        'print "hello"\n',
        "try:\n    run()\n",
        "try:\n    run()\nexcept ValueError, KeyError as error:\n    raise error\n",
        "if x ==:\n    a = 1\nelse:\n    a = 2\n",
        "class A:\n    def b(self:\n        return 1\n\n    def c(self):\n        return 2\n",
        "text = 'not closed\n",
        "  indented = 1\n",
        "if a:\n        b = 1\n    c = 2\n",
        "for x in y\n    print(x)\n",
        "return = 5\n",
    ],
)
@pytest.mark.parametrize("first", [True, False])
def test_the_rest_of_the_file_is_checked(broken, first):
    with pytest.raises(SyntaxError):
        ast.parse(broken)
    code = broken + SQL if first else SQL + broken
    found, line = rules(code)
    assert found == [(code.splitlines().index(SQL.splitlines()[1]) + 1, "ZTG-PY-001")]
    assert line is not None


def test_several_broken_lines():
    prints = "".join(f'print "line {n}"\n' for n in range(MAX_ATTEMPTS - 1))
    assert rules(prints + SQL)[0] == [(MAX_ATTEMPTS + 1, "ZTG-PY-001")]


def test_the_attempts_have_a_limit():
    prints = 'print "line"\n' * 5_000
    assert rules(prints + SQL) == ([], 1)


def test_syntax_of_a_newer_python_does_not_hide_the_rest():
    # Valid from Python 3.12 on.
    newer = 'x = f"{d["key"]}"\ntype Pair = tuple[int, int]\n'
    found, line = rules(newer + SQL)
    assert found == [(4, "ZTG-PY-001")]
    assert (line is None) == (sys.version_info >= (3, 12))


def test_line_numbers_with_windows_line_endings():
    assert rules(("def broken(:\n\n" + SQL).replace("\n", "\r\n"))[0] == [(4, "ZTG-PY-001")]


@pytest.mark.parametrize("code", ["(", ")", "\\", "'''", "\x00", "def", "try:", "\n\n(\n\n", ":"])
def test_a_file_with_nothing_to_read_never_raises(code):
    found, line = rules(code)
    assert found == [] and line is not None


def test_a_correct_file_is_complete():
    assert rules("x = 1\n") == ([], None)


def test_the_result_says_which_files_were_checked_in_part(tmp_path):
    path = tmp_path / "app.py"
    path.write_text(SQL + "def broken(:\n", encoding="utf-8")
    result = scan_file(path, [PythonRulesDetector()])
    assert [f.rule_id for f in result.findings] == ["ZTG-PY-001"]
    assert result.broken == [(path, 3)]


def test_scan_never_calls_a_broken_file_clean(tmp_path):
    (tmp_path / "app.py").write_text("x = 1\ndef broken(:\n", encoding="utf-8")
    code, out, err = scan(tmp_path, "app.py")
    assert (code, out) == (
        EXIT_CLEAN,
        "zero-token-guard: no problems found in the code that was checked\n",
    )
    python = f"{sys.version_info.major}.{sys.version_info.minor}"
    assert err == (
        f"zero-token-guard: app.py:2  Python {python} cannot read this line (syntax error), so "
        "the code around it was not checked\n"
    )


def test_scan_reports_the_rest_and_lists_a_few_files(tmp_path):
    for number in range(12):
        (tmp_path / f"m{number:02}.py").write_text(SQL + "def broken(:\n", encoding="utf-8")
    code, out, err = scan(tmp_path)
    assert code == EXIT_FINDINGS
    assert out.startswith("zero-token-guard found 12 problems:")
    assert len(err.splitlines()) == 11
    assert err.splitlines()[-1] == "zero-token-guard: +2 more files like these"


def test_code_too_nested_for_the_rules_is_not_called_clean(tmp_path, monkeypatch):
    def too_deep(self, source):
        raise RecursionError

    monkeypatch.setattr(PythonRulesDetector, "scan", too_deep)
    (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")
    _, out, err = scan(tmp_path, "app.py")
    assert out == "zero-token-guard: no problems found in the code that was checked\n"
    assert err == "zero-token-guard: some checks did not run (python: RecursionError)\n"
