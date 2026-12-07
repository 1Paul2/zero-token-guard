"""Timeouts and safe failure (issue #11): the hook must never block or break the session."""

import io
import json
import os
import subprocess
import sys
import textwrap
import time

from zero_token_guard import cli
from zero_token_guard.detectors import Detector
from zero_token_guard.findings import Finding, Severity
from zero_token_guard.hook import EXIT_FINDINGS, EXIT_OK, MAX_WARNING_LENGTH, main
from zero_token_guard.limits import DEFAULT_TIME_BUDGET, HOOK_TIMEOUT, NETWORK_TIMEOUT
from zero_token_guard.runner import scan_file


class Hanging(Detector):
    name = "hanging"

    def scan(self, source):
        time.sleep(60)
        return []


class Raising(Detector):
    name = "raising"

    def scan(self, source):
        raise ValueError("secret value AKIAIOSFODNN7EXAMPLE inside an error message")


class Marker(Detector):
    name = "marker"

    def scan(self, source):
        return [
            Finding(source.path, 1, "ZTG-TEST-001", "Test marker", Severity.HIGH, "", "fix", None)
        ]


def run(tmp_path, detectors, budget=0.5):
    path = tmp_path / "app.py"
    path.write_text("x = 1\n", encoding="utf-8")
    payload = {
        "hook_event_name": "PostToolUse",
        "tool_name": "Write",
        "tool_input": {"file_path": str(path)},
    }
    stderr = io.BytesIO()
    start = time.monotonic()
    code = main(
        stdin=io.BytesIO(json.dumps(payload).encode()),
        stderr=stderr,
        detectors=detectors,
        env={"CLAUDE_PROJECT_DIR": str(tmp_path)},
        time_budget=budget,
    )
    return code, stderr.getvalue().decode("utf-8"), time.monotonic() - start


# --- the two cases required by the issue ----------------------------------------------------


def test_a_detector_that_raises_ends_with_exit_0_and_one_warning(tmp_path):
    code, err, _ = run(tmp_path, [Raising()])
    assert code == EXIT_OK
    assert err == "zero-token-guard: some checks did not run (raising: ValueError)\n"
    assert "AKIA" not in err  # error messages are never printed, only the error type


def test_a_detector_that_hangs_ends_with_exit_0_within_the_budget(tmp_path):
    code, err, elapsed = run(tmp_path, [Hanging()], budget=0.3)
    assert code == EXIT_OK
    assert err == "zero-token-guard: some checks did not run (hanging: timeout)\n"
    assert elapsed < 3


# --- behavior around the budget -------------------------------------------------------------


def test_findings_from_other_detectors_are_still_reported(tmp_path):
    code, err, _ = run(tmp_path, [Marker(), Raising(), Hanging()], budget=0.3)
    assert code == EXIT_FINDINGS
    assert err.startswith("zero-token-guard found 1 problem:")
    assert "did not run" not in err  # warnings never add tokens to a report


def test_detectors_after_the_budget_are_skipped(tmp_path):
    path = tmp_path / "a.py"
    path.write_text("x", encoding="utf-8")
    result = scan_file(path, [Hanging(), Marker()], deadline=time.monotonic() + 0.2)
    assert result.errors == ["hanging: timeout", "marker: time budget exceeded"]


def test_a_detector_is_not_started_with_only_a_sliver_of_the_budget_left(tmp_path):
    # A few milliseconds left is what a coarse clock can show right after a timeout.
    path = tmp_path / "a.py"
    path.write_text("x", encoding="utf-8")
    result = scan_file(path, [Marker()], deadline=time.monotonic() + 0.01)
    assert (result.findings, result.errors) == ([], ["marker: time budget exceeded"])


def test_warning_is_a_single_short_line(tmp_path):
    many = []
    for n in range(50):
        many.append(type(f"Broken{n}", (Raising,), {"name": f"broken-detector-{n}"})())
    _, err, _ = run(tmp_path, many)
    assert err.count("\n") == 1
    assert len(err.rstrip("\n")) <= MAX_WARNING_LENGTH


def test_a_broken_stderr_does_not_change_the_exit_code(tmp_path):
    class BrokenStream(io.BytesIO):
        def write(self, data):
            raise OSError("stderr closed")

    path = tmp_path / "app.py"
    path.write_text("x", encoding="utf-8")
    payload = {"tool_name": "Write", "tool_input": {"file_path": str(path)}}
    code = main(
        stdin=io.BytesIO(json.dumps(payload).encode()),
        stderr=BrokenStream(),
        detectors=[Raising()],
        env={"CLAUDE_PROJECT_DIR": str(tmp_path)},
    )
    assert code == EXIT_OK


def test_limits_are_consistent():
    assert 0 < NETWORK_TIMEOUT < DEFAULT_TIME_BUDGET < HOOK_TIMEOUT


# --- nothing ever reaches Claude as a traceback ---------------------------------------------


def test_real_process_with_hanging_and_raising_detectors(tmp_path):
    script = textwrap.dedent(
        """
        import sys, time
        from zero_token_guard.detectors import Detector
        from zero_token_guard.hook import main

        class Hanging(Detector):
            name = "hanging"
            def scan(self, source):
                time.sleep(60)

        class Raising(Detector):
            name = "raising"
            def scan(self, source):
                raise RuntimeError("boom")

        sys.exit(main(detectors=[Raising(), Hanging()], time_budget=0.5))
        """
    )
    path = tmp_path / "app.py"
    path.write_text("x = 1\n", encoding="utf-8")
    payload = {"tool_name": "Edit", "tool_input": {"file_path": str(path)}}
    start = time.monotonic()
    result = subprocess.run(
        [sys.executable, "-c", script],
        input=json.dumps(payload).encode(),
        capture_output=True,
        env={**os.environ, "CLAUDE_PROJECT_DIR": str(tmp_path)},
        timeout=30,
        check=False,
    )
    assert time.monotonic() - start < 10  # the sleeping thread does not keep the process alive
    assert result.returncode == 0
    assert result.stdout == b""
    assert b"Traceback" not in result.stderr
    assert result.stderr.decode().count("\n") == 1


def test_a_module_that_fails_to_import_still_exits_0(monkeypatch):
    import zero_token_guard

    monkeypatch.delattr(zero_token_guard, "hook", raising=False)
    monkeypatch.setitem(sys.modules, "zero_token_guard.hook", None)  # import now fails
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(b"must not be read")))
    assert cli.main(["hook"]) == 0
    assert sys.stdin.read() == "must not be read"  # the hook never ran
