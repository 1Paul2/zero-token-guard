"""The common shape of a finding, shared by every detector, the formatter and the CLI."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from enum import IntEnum
from pathlib import Path


class Severity(IntEnum):
    """How serious a finding is. Higher values are more serious, so severities can be compared
    (`Severity.HIGH > Severity.MEDIUM`) and used as a threshold (#13)."""

    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    def __str__(self) -> str:
        return self.name.lower()

    @classmethod
    def parse(cls, value: str) -> Severity:
        """`Severity.parse("high")` -> `Severity.HIGH` (case-insensitive)."""
        try:
            return cls[value.strip().upper()]
        except KeyError:
            choices = ", ".join(str(s) for s in cls)
            raise ValueError(f"unknown severity {value!r} (expected one of: {choices})") from None


#: Findings below this severity are not reported unless the user lowers the threshold
#: (config file #22, `scan --min-severity` #27).
DEFAULT_MIN_SEVERITY = Severity.HIGH


@dataclass(frozen=True)
class Finding:
    """One problem found in one file.

    `message` may describe the matched code and is only shown where masking applies (#14);
    the compact message sent to Claude uses the rule ID, title, CWE and fix hint.
    """

    file: Path
    line: int
    rule_id: str
    title: str
    severity: Severity
    message: str
    fix_hint: str
    cwe: str | None = None
    #: Identifies "the same problem" across edits: a hash of the rule, the file and the
    #: flagged line's text (not its number, so it survives lines moving). Set by the runner.
    fingerprint: str = field(default="", compare=False)


def at_least(findings: Iterable[Finding], minimum: Severity) -> list[Finding]:
    """The findings whose severity is `minimum` or higher."""
    return [finding for finding in findings if finding.severity >= minimum]
