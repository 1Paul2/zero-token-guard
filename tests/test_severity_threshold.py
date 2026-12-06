"""Severity threshold (issue #13)."""

import io
import json

import pytest

from zero_token_guard.detectors import Detector
from zero_token_guard.findings import DEFAULT_MIN_SEVERITY, Finding, Severity, at_least
from zero_token_guard.hook import EXIT_FINDINGS, EXIT_OK, main
from zero_token_guard.session import CACHE_DIR_ENV


class OnePerSeverity(Detector):
    """Reports one finding of each severity, on lines 1 to 4."""

    name = "levels"

    def scan(self, source):
        return [
            Finding(source.path, level.value, f"ZTG-{level.name}", str(level), level, "", "fix")
            for level in Severity
        ]


def run(tmp_path, session="s", **options):
    path = tmp_path / "app.py"
    path.write_text("1\n2\n3\n4\n", encoding="utf-8")
    payload = {"session_id": session, "tool_name": "Write", "tool_input": {"file_path": str(path)}}
    stderr = io.BytesIO()
    code = main(
        stdin=io.BytesIO(json.dumps(payload).encode()),
        stderr=stderr,
        detectors=[OnePerSeverity()],
        env={"CLAUDE_PROJECT_DIR": str(tmp_path), CACHE_DIR_ENV: str(tmp_path / "cache")},
        **options,
    )
    reported = [line.split()[1] for line in stderr.getvalue().decode().splitlines()[1:]]
    return code, reported


def test_default_threshold_is_high():
    assert DEFAULT_MIN_SEVERITY is Severity.HIGH


def test_by_default_only_high_and_critical_are_reported(tmp_path):
    assert run(tmp_path) == (EXIT_FINDINGS, ["ZTG-CRITICAL", "ZTG-HIGH"])


@pytest.mark.parametrize(
    ("minimum", "expected"),
    [
        (Severity.LOW, ["ZTG-CRITICAL", "ZTG-HIGH", "ZTG-MEDIUM", "ZTG-LOW"]),
        (Severity.MEDIUM, ["ZTG-CRITICAL", "ZTG-HIGH", "ZTG-MEDIUM"]),
        (Severity.CRITICAL, ["ZTG-CRITICAL"]),
    ],
)
def test_custom_threshold(tmp_path, minimum, expected):
    assert run(tmp_path, min_severity=minimum) == (EXIT_FINDINGS, expected)


def test_only_findings_below_the_threshold_means_clean(tmp_path):
    class LowOnly(OnePerSeverity):
        def scan(self, source):
            return [f for f in super().scan(source) if f.severity < Severity.HIGH]

    path = tmp_path / "app.py"
    path.write_text("1\n2\n", encoding="utf-8")
    stderr = io.BytesIO()
    payload = {"tool_name": "Write", "tool_input": {"file_path": str(path)}}
    code = main(
        stdin=io.BytesIO(json.dumps(payload).encode()),
        stderr=stderr,
        detectors=[LowOnly()],
        env={"CLAUDE_PROJECT_DIR": str(tmp_path)},
    )
    assert (code, stderr.getvalue()) == (EXIT_OK, b"")


def test_findings_below_the_threshold_do_not_use_up_the_repeat_limit(tmp_path):
    for _ in range(3):
        run(tmp_path, session="same")  # only HIGH and CRITICAL are counted
    code, reported = run(tmp_path, session="same", min_severity=Severity.LOW)
    assert (code, reported) == (EXIT_FINDINGS, ["ZTG-MEDIUM", "ZTG-LOW"])


def test_at_least():
    findings = OnePerSeverity().scan(type("Src", (), {"path": None})())
    assert [f.severity for f in at_least(findings, Severity.MEDIUM)] == [
        Severity.MEDIUM,
        Severity.HIGH,
        Severity.CRITICAL,
    ]
