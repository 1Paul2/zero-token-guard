"""Exit code behavior of the hook (issue #10).

Matches docs/hooks-notes.md: clean -> exit 0 with no output; findings -> exit 2 with the
compact message on stderr, which Claude Code shows to Claude.
"""

import io
import json
import os
import subprocess
import sys
import textwrap

from zero_token_guard.detectors import Detector
from zero_token_guard.findings import Finding, Severity
from zero_token_guard.hook import EXIT_FINDINGS, EXIT_OK, main


class MarkerDetector(Detector):
    name = "marker"

    def scan(self, source):
        return [
            Finding(
                source.path,
                number,
                "ZTG-TEST-001",
                "Test marker",
                Severity.HIGH,
                "contains DANGER",
                "remove the marker",
                "CWE-000",
            )
            for number, line in enumerate(source.lines, start=1)
            if "DANGER" in line
        ]


MARKER = MarkerDetector()


def run_hook(root, rel, content, detectors=(MARKER,)):
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    payload = {
        "hook_event_name": "PostToolUse",
        "tool_name": "Write",
        "tool_input": {"file_path": str(path), "content": content},
    }
    stderr = io.BytesIO()
    code = main(
        stdin=io.BytesIO(json.dumps(payload).encode("utf-8")),
        stderr=stderr,
        detectors=list(detectors),
        env={"CLAUDE_PROJECT_DIR": str(root)},
    )
    return code, stderr.getvalue().decode("utf-8")


def test_clean_file_exits_0_with_no_output(tmp_path):
    assert run_hook(tmp_path, "app.py", "print('hi')\n") == (EXIT_OK, "")


def test_findings_exit_2_with_the_compact_message(tmp_path):
    code, message = run_hook(tmp_path, "src/app.py", "ok\nx = 'DANGER'\n")
    assert code == EXIT_FINDINGS == 2
    assert message == (
        "zero-token-guard found 1 problem:\n"
        "src/app.py:2  ZTG-TEST-001 Test marker (CWE-000)  remove the marker\n"
    )


def test_message_is_utf8_even_with_non_ascii_paths(tmp_path):
    code, message = run_hook(tmp_path, "módulo/café.py", "DANGER\n")
    assert code == 2
    assert "módulo/café.py:1" in message


def test_skipped_files_are_not_reported(tmp_path):
    assert run_hook(tmp_path, "node_modules/pkg/index.js", "DANGER\n") == (EXIT_OK, "")


def test_a_failing_detector_alone_does_not_report_or_block(tmp_path):
    class Broken(Detector):
        name = "broken"

        def scan(self, source):
            raise RuntimeError("bug")

    # Exit 0 (Claude sees nothing); one warning line for the user (#11).
    assert run_hook(tmp_path, "app.py", "DANGER\n", [Broken()]) == (
        EXIT_OK,
        "zero-token-guard: some checks did not run (broken: RuntimeError)\n",
    )


def test_an_unexpected_internal_error_exits_0(tmp_path):
    class NotADetector:
        pass  # has neither handles() nor scan()

    code, warning = run_hook(tmp_path, "app.py", "DANGER\n", [NotADetector()])
    assert code == EXIT_OK
    assert warning.startswith("zero-token-guard: ") and warning.count("\n") == 1


def test_real_process_exit_codes_and_streams(tmp_path):
    """Run the hook as Claude Code does: a separate process with the JSON on stdin."""
    script = textwrap.dedent(
        """
        import sys
        from zero_token_guard.detectors import Detector
        from zero_token_guard.findings import Finding, Severity
        from zero_token_guard.hook import main

        class Marker(Detector):
            name = "marker"
            def scan(self, source):
                return [
                    Finding(source.path, n, "ZTG-TEST-001", "Test marker", Severity.HIGH,
                            "", "remove the marker", "CWE-000")
                    for n, line in enumerate(source.lines, 1) if "DANGER" in line
                ]

        sys.exit(main(detectors=[Marker()]))
        """
    )
    results = {}
    for name, content in [("clean.py", "ok\n"), ("dirty.py", "DANGER\n")]:
        path = tmp_path / name
        path.write_text(content, encoding="utf-8")
        payload = {
            "hook_event_name": "PostToolUse",
            "tool_name": "Edit",
            "tool_input": {"file_path": str(path)},
        }
        results[name] = subprocess.run(
            [sys.executable, "-c", script],
            input=json.dumps(payload).encode("utf-8"),
            capture_output=True,
            env={**os.environ, "CLAUDE_PROJECT_DIR": str(tmp_path)},
            check=False,
        )

    clean, dirty = results["clean.py"], results["dirty.py"]
    assert (clean.returncode, clean.stdout, clean.stderr) == (0, b"", b"")
    assert (dirty.returncode, dirty.stdout) == (2, b"")
    assert dirty.stderr.decode("utf-8").splitlines() == [
        "zero-token-guard found 1 problem:",
        "dirty.py:1  ZTG-TEST-001 Test marker (CWE-000)  remove the marker",
    ]
