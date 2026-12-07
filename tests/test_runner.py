"""Finding model, detector interface and single-pass runner (issue #8)."""

import ast
from pathlib import Path

import pytest

from zero_token_guard.detectors import Detector, SourceFile, default_detectors
from zero_token_guard.findings import Finding, Severity
from zero_token_guard.runner import scan_file, scan_files


class MarkerDetector(Detector):
    """Dummy detector: reports every line that contains MARKER."""

    name = "marker"

    def __init__(self, marker="DANGER", extensions=None):
        self.marker = marker
        self.extensions = extensions

    def scan(self, source):
        return [
            Finding(
                file=source.path,
                line=number,
                rule_id="TEST-001",
                title="Marker found",
                severity=Severity.HIGH,
                message=f"line contains {self.marker}",
                fix_hint="remove the marker",
                cwe="CWE-000",
            )
            for number, line in enumerate(source.lines, start=1)
            if self.marker in line
        ]


class PythonFunctionCounter(Detector):
    """Dummy Python detector: one finding per function, using the shared AST."""

    name = "functions"
    extensions = frozenset({".py"})

    def scan(self, source):
        tree = source.python_ast
        if tree is None:
            return []
        return [
            Finding(source.path, node.lineno, "TEST-PY", "Function", Severity.LOW, "", "")
            for node in ast.walk(tree)
            if isinstance(node, ast.FunctionDef)
        ]


class BrokenDetector(Detector):
    name = "broken"

    def scan(self, source):
        raise RuntimeError("bug in a detector")


def write(tmp_path: Path, name: str, text: str) -> Path:
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return path


# --- the interface works --------------------------------------------------------------------


def test_dummy_detector_reports_findings_with_line_numbers(tmp_path):
    path = write(tmp_path, "app.py", "ok\nDANGER here\nok\nDANGER again\n")
    result = scan_file(path, [MarkerDetector()])
    assert [f.line for f in result.findings] == [2, 4]
    first = result.findings[0]
    assert (first.file, first.rule_id, first.cwe, first.severity) == (
        path,
        "TEST-001",
        "CWE-000",
        Severity.HIGH,
    )
    assert result.errors == []


def test_detectors_only_run_on_the_file_types_they_handle(tmp_path):
    js_only = MarkerDetector(extensions=frozenset({".js"}))
    assert scan_file(write(tmp_path, "a.py", "DANGER"), [js_only]).findings == []
    assert len(scan_file(write(tmp_path, "b.JS", "DANGER"), [js_only]).findings) == 1


def test_scan_files_merges_results(tmp_path):
    paths = [write(tmp_path, "a.py", "DANGER"), write(tmp_path, "b.py", "DANGER\nDANGER")]
    assert len(scan_files(paths, [MarkerDetector()]).findings) == 3


def test_default_detectors_follow_the_interface():
    detectors = default_detectors()
    assert detectors
    assert all(isinstance(d, Detector) and d.name for d in detectors)
    assert len({d.name for d in detectors}) == len(detectors)


# --- each file is read only once ------------------------------------------------------------


def test_each_file_is_read_once_for_all_detectors(tmp_path, monkeypatch):
    path = write(tmp_path, "app.py", "def f():\n    return 'DANGER'\n")
    reads = []
    original = Path.read_bytes

    def counting_read_bytes(self):
        reads.append(self)
        return original(self)

    monkeypatch.setattr(Path, "read_bytes", counting_read_bytes)
    detectors = [MarkerDetector(), MarkerDetector("return"), PythonFunctionCounter()]
    result = scan_file(path, detectors)
    assert len(result.findings) == 3
    assert reads == [path]


def test_python_ast_is_parsed_once_and_shared(tmp_path, monkeypatch):
    path = write(tmp_path, "app.py", "def f():\n    pass\n\ndef g():\n    pass\n")
    parses = []
    original = ast.parse

    def counting_parse(*args, **kwargs):
        parses.append(1)
        return original(*args, **kwargs)

    monkeypatch.setattr(ast, "parse", counting_parse)
    result = scan_file(path, [PythonFunctionCounter(), PythonFunctionCounter()])
    assert len(result.findings) == 4
    assert len(parses) == 1


def test_file_is_not_read_when_no_detector_handles_it(tmp_path, monkeypatch):
    path = write(tmp_path, "notes.md", "DANGER")
    monkeypatch.setattr(Path, "read_bytes", lambda self: pytest.fail("file was read"))
    assert scan_file(path, [PythonFunctionCounter()]).findings == []


# --- robustness -----------------------------------------------------------------------------


def test_a_broken_detector_does_not_stop_the_others(tmp_path):
    path = write(tmp_path, "app.py", "DANGER")
    result = scan_file(path, [BrokenDetector(), MarkerDetector()])
    assert len(result.findings) == 1
    assert result.errors == ["broken: RuntimeError"]


def test_a_detector_failing_in_handles_does_not_stop_the_others(tmp_path):
    class BadHandles(MarkerDetector):
        name = "bad-handles"

        def handles(self, path):
            raise ValueError("oops")

    result = scan_file(write(tmp_path, "app.py", "DANGER"), [BadHandles(), MarkerDetector()])
    assert len(result.findings) == 1
    assert result.errors == ["bad-handles: ValueError"]


def test_python_syntax_error_gives_no_ast_and_no_output(tmp_path, capsys):
    path = write(tmp_path, "broken.py", "def f(:\n    x = '\\d'\n")
    assert scan_file(path, [PythonFunctionCounter()]).findings == []
    assert capsys.readouterr() == ("", "")


def test_invalid_escape_warning_is_not_printed(tmp_path, capfd):
    path = write(tmp_path, "regex.py", "import re\npattern = '\\d+'\n")
    source = SourceFile(path, path.read_text(encoding="utf-8"))
    assert source.python_ast is not None
    assert capfd.readouterr().err == ""


def test_missing_file_gives_an_empty_result(tmp_path):
    result = scan_file(tmp_path / "deleted.py", [MarkerDetector()])
    assert (result.findings, result.errors) == ([], [])


def test_invalid_utf8_is_replaced_not_fatal(tmp_path):
    path = tmp_path / "latin1.py"
    path.write_bytes(b"name = 'Jos\xe9'  # DANGER\n")
    result = scan_file(path, [MarkerDetector()])
    assert len(result.findings) == 1


# --- severity -------------------------------------------------------------------------------


def test_severities_are_ordered():
    assert Severity.LOW < Severity.MEDIUM < Severity.HIGH < Severity.CRITICAL


@pytest.mark.parametrize("text", ["high", "HIGH", " High "])
def test_severity_parse(text):
    assert Severity.parse(text) is Severity.HIGH
    assert str(Severity.HIGH) == "high"


def test_unknown_severity_is_rejected():
    with pytest.raises(ValueError, match="expected one of: low, medium, high, critical"):
        Severity.parse("urgent")


@pytest.mark.parametrize(
    ("name", "lines", "rule"),
    [
        ("app.py", [b"x = 1", b"eval(user_input)"], "ZTG-PY-002"),
        ("app.js", [b"const x = 1;", b"eval(userInput);"], "ZTG-JS-001"),
    ],
)
@pytest.mark.parametrize("newline", [b"\n", b"\r\n"], ids=["lf", "crlf"])
def test_a_byte_order_mark_does_not_hide_a_finding(tmp_path, name, lines, rule, newline):
    """Some Windows editors start every file with a UTF-8 byte order mark."""
    import codecs

    path = tmp_path / name
    path.write_bytes(codecs.BOM_UTF8 + newline.join(lines) + newline)
    result = scan_file(path, default_detectors())
    assert [(f.line, f.rule_id) for f in result.findings] == [(2, rule)]
    assert result.errors == []
