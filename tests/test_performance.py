"""Catch big slowdowns of the hook (issue #37). Results and method: docs/performance.md.

The limits are several times the times measured today, so a slow CI machine does not fail
by chance, while a real regression (a rule that becomes quadratic, a detector that reads a
file twice) still does.
"""

import importlib.util
import io
import json
import time
from pathlib import Path

import pytest

from zero_token_guard.config import Config
from zero_token_guard.hook import main
from zero_token_guard.runner import scan_file

ROOT = Path(__file__).resolve().parents[1]

#: Seconds. Measured today on a desktop: about 0.6 s per 10,000-line file in process.
LARGE_FILE_LIMIT = 5.0
#: Seconds for the whole hook, in process, on a 1,000-line file (about 0.05 s today).
HOOK_LIMIT = 2.0


def benchmark():
    spec = importlib.util.spec_from_file_location(
        "benchmark_hook", ROOT / "scripts" / "benchmark_hook.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize(("name", "make"), [("big.py", "python_source"), ("big.js", "js_source")])
def test_a_large_file_is_scanned_quickly(tmp_path, name, make):
    path = tmp_path / name
    path.write_text(getattr(benchmark(), make)(10_000), encoding="utf-8")
    start = time.perf_counter()
    result = scan_file(path, Config().detectors())
    elapsed = time.perf_counter() - start
    assert result.findings == [] and result.errors == []  # the sample is clean
    assert elapsed < LARGE_FILE_LIMIT, f"{name}: {elapsed:.2f} s"


def test_the_hook_is_quick_on_a_normal_file(tmp_path):
    path = tmp_path / "orders.py"
    path.write_text(benchmark().python_source(1_000), encoding="utf-8")
    payload = {"tool_name": "Write", "tool_input": {"file_path": str(path)}}
    stderr = io.BytesIO()
    start = time.perf_counter()
    code = main(
        stdin=io.BytesIO(json.dumps(payload).encode()),
        stderr=stderr,
        env={"CLAUDE_PROJECT_DIR": str(tmp_path)},
    )
    elapsed = time.perf_counter() - start
    assert (code, stderr.getvalue()) == (0, b"")
    assert elapsed < HOOK_LIMIT, f"{elapsed:.2f} s"
