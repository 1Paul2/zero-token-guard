"""Single-pass runner: read each file once and run every applicable detector on it."""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from zero_token_guard.detectors.base import Detector, SourceFile
from zero_token_guard.findings import Finding


@dataclass
class ScanResult:
    findings: list[Finding] = field(default_factory=list)
    #: Detectors that failed, as "name: ErrorType". Never shown to Claude (see #11).
    errors: list[str] = field(default_factory=list)


def read_source(path: Path) -> SourceFile | None:
    """Read `path` once. Returns None if it cannot be read."""
    try:
        data = path.read_bytes()
    except OSError:
        return None
    return SourceFile(path, data.decode("utf-8", errors="replace"))


def scan_file(path: Path, detectors: Sequence[Detector]) -> ScanResult:
    """Run every detector that handles `path` on a single read of the file.

    A detector that raises is recorded in `errors` and the others still run.
    """
    result = ScanResult()
    applicable = []
    for detector in detectors:
        try:
            if detector.handles(path):
                applicable.append(detector)
        except Exception as exc:  # a broken detector must not stop the others
            result.errors.append(_describe(detector, exc))
    if not applicable:
        return result

    source = read_source(path)
    if source is None:
        return result
    for detector in applicable:
        try:
            result.findings.extend(detector.scan(source))
        except Exception as exc:  # a broken detector must not stop the others
            result.errors.append(_describe(detector, exc))
    return result


def scan_files(paths: Iterable[Path], detectors: Sequence[Detector]) -> ScanResult:
    total = ScanResult()
    for path in paths:
        result = scan_file(path, detectors)
        total.findings.extend(result.findings)
        total.errors.extend(result.errors)
    return total


def _describe(detector: Detector, exc: Exception) -> str:
    name = getattr(detector, "name", type(detector).__name__)
    return f"{name}: {type(exc).__name__}"
