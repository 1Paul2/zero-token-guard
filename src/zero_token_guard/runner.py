"""Single-pass runner: read each file once and run every applicable detector on it.

The runner protects the session from broken or slow detectors: a detector that raises is
recorded and skipped, and a detector that runs past the time budget is abandoned (it keeps
running in a background thread that dies with the process) while the others go on.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import TypeVar

from zero_token_guard.detectors.base import Detector, SourceFile
from zero_token_guard.filters import DEFAULT_MAX_BYTES, LOCKFILE_NAMES
from zero_token_guard.findings import Finding
from zero_token_guard.suppress import finalize
from zero_token_guard.text import decode_source

T = TypeVar("T")

#: A detector is only started if at least this much of the budget is left. On some systems
#: (Windows) the monotonic clock moves in steps of about 16 ms, so right after a detector
#: times out the clock can still show a few milliseconds left; starting another detector
#: in that sliver makes the result depend on timing.
MIN_DETECTOR_TIME = 0.05


class DetectorTimeout(Exception):
    """A detector did not finish within the remaining time budget."""


@dataclass
class ScanResult:
    findings: list[Finding] = field(default_factory=list)
    #: Checks that did not complete, as "name: reason". Only names and error types are kept,
    #: never error messages, which could contain file content.
    errors: list[str] = field(default_factory=list)
    #: Files with a line that Python cannot read, and the number of that line: the code around it
    #: was not checked.
    broken: list[tuple[Path, int]] = field(default_factory=list)


# Correccion - Poll: a file that starts with a byte order mark is scanned like any other
def read_source(path: Path) -> SourceFile | None:
    """Read `path` once. Returns None if it cannot be read."""
    try:
        data = path.read_bytes()
    except OSError:
        return None
    return SourceFile(path, decode_source(data))


# Correccion - Poll: a detector could still start with a few milliseconds left after another
# one timed out (coarse clock on Windows), so the skipped checks changed from run to run.
def scan_file(
    path: Path, detectors: Sequence[Detector], deadline: float | None = None
) -> ScanResult:
    """Run every detector that handles `path` on a single read of the file.

    `deadline` is a `time.monotonic()` value. Detectors that would start with less than
    `MIN_DETECTOR_TIME` left are skipped, and a detector still running at the deadline is
    abandoned. In both cases, and when a detector raises, the problem is recorded in
    `errors` and the others still run.
    """
    result = ScanResult()
    try:
        size = path.stat().st_size
    except OSError:
        size = 0
    applicable = _applicable(path, detectors, result, size)
    if not applicable:
        return result
    source = read_source(path)
    if source is None:
        return result
    return _run(source, applicable, deadline, result)


def scan_source(
    source: SourceFile, detectors: Sequence[Detector], deadline: float | None = None
) -> ScanResult:
    """Like `scan_file`, for content that is already in memory (e.g. staged in git, #27)."""
    result = ScanResult()
    applicable = _applicable(source.path, detectors, result, len(source.text))
    return _run(source, applicable, deadline, result) if applicable else result


# Correccion - Poll: a large lockfile only goes to the detectors that read its versions (#171)
def _applicable(
    path: Path, detectors: Sequence[Detector], result: ScanResult, size: int = 0
) -> list[Detector]:
    large_lockfile = path.name.casefold() in LOCKFILE_NAMES and size > DEFAULT_MAX_BYTES
    applicable = []
    for detector in detectors:
        if large_lockfile and not detector.reads_large_lockfiles:
            continue
        try:
            if detector.handles(path):
                applicable.append(detector)
        except Exception as exc:  # a broken detector must not stop the others
            result.errors.append(_describe(detector, type(exc).__name__))
    return applicable


def _run(
    source: SourceFile,
    applicable: Sequence[Detector],
    deadline: float | None,
    result: ScanResult,
) -> ScanResult:
    for detector in applicable:
        remaining = None if deadline is None else deadline - time.monotonic()
        if remaining is not None and remaining < MIN_DETECTOR_TIME:
            result.errors.append(_describe(detector, "time budget exceeded"))
            continue
        try:
            result.findings.extend(_call_with_timeout(detector.scan, source, remaining))
        except DetectorTimeout:
            result.errors.append(_describe(detector, "timeout"))
        except Exception as exc:  # a broken detector must not stop the others
            result.errors.append(_describe(detector, type(exc).__name__))
    result.findings = finalize(result.findings, source.lines)
    if source.broken_line is not None:
        result.broken.append((source.path, source.broken_line))
    return result


def scan_files(
    paths: Iterable[Path], detectors: Sequence[Detector], deadline: float | None = None
) -> ScanResult:
    total = ScanResult()
    for path in paths:
        result = scan_file(path, detectors, deadline)
        total.findings.extend(result.findings)
        total.errors.extend(result.errors)
        total.broken.extend(result.broken)
    return total


def _call_with_timeout(
    func: Callable[[SourceFile], T], arg: SourceFile, timeout: float | None
) -> T:
    """Call `func(arg)`, giving up after `timeout` seconds (None = no limit).

    The call runs in a daemon thread: if it never returns, it does not keep the process alive.
    Errors raised by `func` are re-raised here, so they are never printed by the thread.
    """
    if timeout is None:
        return func(arg)
    outcome: dict[str, object] = {}

    def target() -> None:
        try:
            outcome["value"] = func(arg)
        except BaseException as exc:  # reported to the caller instead of printed
            outcome["error"] = exc

    worker = threading.Thread(target=target, name="zero-token-guard-detector", daemon=True)
    worker.start()
    worker.join(timeout)
    if worker.is_alive():
        raise DetectorTimeout
    if "error" in outcome:
        error = outcome["error"]
        if isinstance(error, Exception):
            raise error
        raise RuntimeError(type(error).__name__)
    return outcome["value"]  # type: ignore[return-value]


def _describe(detector: Detector, reason: str) -> str:
    name = getattr(detector, "name", type(detector).__name__)
    return f"{name}: {reason}"
