"""Privacy and safe output (issue #14): no output path prints an unmasked secret."""

import ast
import io
import json
from pathlib import Path

import pytest

import zero_token_guard
from zero_token_guard.detectors import Detector
from zero_token_guard.findings import Finding, Severity
from zero_token_guard.hook import main
from zero_token_guard.privacy import MASK, NETWORK_MODULES, mask
from zero_token_guard.session import CACHE_DIR_ENV

SECRET = "AKIAIOSFODNN7EXAMPLE"
PACKAGE_DIR = Path(zero_token_guard.__file__).parent

# --- the masking helper ---------------------------------------------------------------------


def test_mask_keeps_first_4_and_last_3():
    assert mask(SECRET) == "AKIA****PLE"


@pytest.mark.parametrize("value", ["", "a", "hunter2", "short-pass1"])
def test_short_values_are_fully_hidden(value):
    assert mask(value) == MASK


def test_mask_does_not_reveal_the_length():
    assert len(mask("x" * 12)) == len(mask("x" * 500))


def test_mask_never_contains_the_middle_of_the_value():
    value = "ghp_" + "S3CR3TM1DDL3" * 3 + "end"
    assert "S3CR3TM1DDL3" not in mask(value)


# --- every output path ----------------------------------------------------------------------


class LeakyDetector(Detector):
    """A detector that finds a secret, puts it in its message and then fails loudly."""

    name = "leaky"

    def scan(self, source):
        return [
            Finding(
                source.path,
                1,
                "ZTG-SEC-TEST",
                "AWS access key",
                Severity.CRITICAL,
                f"found {SECRET}",  # a careless detector: the message holds the raw value
                "read the key from an environment variable",
                "CWE-798",
            )
        ]


class CrashingDetector(Detector):
    name = "crashing"

    def scan(self, source):
        raise ValueError(f"could not parse {SECRET}")


def run(tmp_path, detectors):
    root = tmp_path / "project"
    root.mkdir(exist_ok=True)
    path = root / "config.py"
    path.write_text(f"KEY = '{SECRET}'\n", encoding="utf-8")
    payload = {"session_id": "s1", "tool_name": "Write", "tool_input": {"file_path": str(path)}}
    stderr = io.BytesIO()
    code = main(
        stdin=io.BytesIO(json.dumps(payload).encode()),
        stderr=stderr,
        detectors=detectors,
        env={"CLAUDE_PROJECT_DIR": str(root), CACHE_DIR_ENV: str(tmp_path / "cache")},
    )
    return code, stderr.getvalue().decode()


def test_report_to_claude_never_contains_the_secret(tmp_path):
    code, message = run(tmp_path, [LeakyDetector()])
    assert code == 2
    assert "AWS access key" in message
    assert SECRET not in message


def test_warnings_never_contain_error_messages(tmp_path):
    code, warning = run(tmp_path, [CrashingDetector()])
    assert code == 0
    assert "crashing: ValueError" in warning
    assert SECRET not in warning


def test_the_cache_never_contains_the_secret(tmp_path):
    run(tmp_path, [LeakyDetector()])
    cache_files = list((tmp_path / "cache").rglob("*"))
    assert any(path.is_file() for path in cache_files)
    for path in cache_files:
        if path.is_file():
            assert SECRET not in path.read_text(encoding="utf-8", errors="replace")


# --- no network outside the allowed modules -------------------------------------------------

NETWORK_IMPORTS = {"socket", "urllib", "http", "ssl", "ftplib", "smtplib", "xmlrpc", "asyncio"}


def imported_modules(path):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            yield from (alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            yield node.module.split(".")[0]


def test_only_allowed_modules_can_use_the_network():
    offenders = []
    for path in sorted(PACKAGE_DIR.rglob("*.py")):
        rel = path.relative_to(PACKAGE_DIR).as_posix()
        if rel in NETWORK_MODULES:
            continue
        used = NETWORK_IMPORTS.intersection(imported_modules(path))
        if used:
            offenders.append(f"{rel}: {sorted(used)}")
    assert offenders == [], "network access outside privacy.NETWORK_MODULES"
