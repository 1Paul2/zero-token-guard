"""Files in UTF-16, as Windows PowerShell 5.1 writes them, are scanned (issue #195)."""

import codecs
import io
import shutil
import subprocess
import sys

import pytest

from fakes import AWS_ID
from zero_token_guard.filters import SNIFF_BYTES, FileFilter
from zero_token_guard.scan import EXIT_CLEAN, EXIT_FINDINGS, run_scan
from zero_token_guard.text import decode_source, is_binary

CODE = "# año\r\neval(input())\r\n"
ENCODED = {
    "utf-8": CODE.encode(),
    "utf-8 with a mark": codecs.BOM_UTF8 + CODE.encode(),
    "utf-16 le": codecs.BOM_UTF16_LE + CODE.encode("utf-16-le"),
    "utf-16 be": codecs.BOM_UTF16_BE + CODE.encode("utf-16-be"),
}


def scan(root, *paths, **kwargs):
    out, err = io.StringIO(), io.StringIO()
    code = run_scan(list(paths), out=out, err=err, cwd=root, env={}, **kwargs)
    return code, out.getvalue()


@pytest.mark.parametrize("data", ENCODED.values(), ids=ENCODED.keys())
def test_the_same_text_comes_out_of_every_encoding(data):
    assert not is_binary(data)
    assert decode_source(data) == CODE


@pytest.mark.parametrize("data", ENCODED.values(), ids=ENCODED.keys())
def test_the_same_problem_is_reported_in_every_encoding(tmp_path, data):
    (tmp_path / "app.py").write_bytes(data)
    code, out = scan(tmp_path)
    assert code == EXIT_FINDINGS
    assert "app.py:2  [high] ZTG-PY-002" in out


def test_a_secret_in_utf_16_is_reported(tmp_path):
    text = f'key = "{AWS_ID}"\n'
    (tmp_path / "settings.txt").write_bytes(codecs.BOM_UTF16_LE + text.encode("utf-16-le"))
    code, out = scan(tmp_path)
    assert (code, "ZTG-SEC-001" in out) == (EXIT_FINDINGS, True)


@pytest.mark.skipif(shutil.which("git") is None, reason="needs git")
@pytest.mark.parametrize("data", ENCODED.values(), ids=ENCODED.keys())
def test_the_pre_commit_check_reads_every_encoding(tmp_path, data):
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    (tmp_path / "app.py").write_bytes(data)
    subprocess.run(["git", "add", "app.py"], cwd=tmp_path, check=True, capture_output=True)
    assert scan(tmp_path, staged=True)[0] == EXIT_FINDINGS


@pytest.mark.parametrize(
    "data",
    [
        b"\x89PNG\x00\x00\x00data",
        codecs.BOM_UTF16_LE + b"\x00\x00\x01\x00" * 100,  # starts like UTF-16, and it is not
        codecs.BOM_UTF32_LE + "eval(input())".encode("utf-32-le"),
        "eval(input())".encode("utf-16-le"),  # without the mark there is no way to be sure
    ],
)
def test_binary_files_are_still_skipped(tmp_path, data):
    path = tmp_path / "data.py"
    path.write_bytes(data)
    assert FileFilter(root=tmp_path).skip_reason(path) == "binary content"
    assert FileFilter(root=tmp_path).skip_reason_for_content(path, data) == "binary content"


def test_a_long_or_damaged_file_in_utf_16(tmp_path):
    long = codecs.BOM_UTF16_LE + ("# é\n" * SNIFF_BYTES + CODE).encode("utf-16-le")
    (tmp_path / "long.py").write_bytes(long)
    assert scan(tmp_path, "long.py")[0] == EXIT_FINDINGS
    (tmp_path / "cut.py").write_bytes(codecs.BOM_UTF16_LE + "x = 1\n".encode("utf-16-le")[:-1])
    assert scan(tmp_path, "cut.py")[0] == EXIT_CLEAN


@pytest.mark.skipif(sys.platform != "win32", reason="needs Windows PowerShell")
def test_a_file_that_powershell_writes(tmp_path):
    command = "'eval(input())' > app.py"
    subprocess.run(
        ["powershell.exe", "-NoProfile", "-Command", command], cwd=tmp_path, check=True, timeout=60
    )
    assert scan(tmp_path)[0] == EXIT_FINDINGS
