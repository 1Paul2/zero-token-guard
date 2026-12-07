"""The compact message Claude receives when there are findings.

Every token in this message is paid for, so it is as short as possible while still saying
where the problem is and how to fix it:

    zero-token-guard found 2 problems:
    src/db.py:42  ZTG-PY-001 SQL injection (CWE-89)  use parameterized queries
    app.py:7  ZTG-SEC-003 AWS access key (CWE-798)  read the key from an environment variable

The message is built only from the rule's fixed text (ID, title, CWE, fix hint) and the
location. It never includes `Finding.message` or the matched code, so it cannot contain a
secret or personal data found in the file.
"""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path

from zero_token_guard.findings import Finding

DEFAULT_MAX_FINDINGS = 5


def format_findings(
    findings: Iterable[Finding],
    root: Path | None = None,
    limit: int | None = DEFAULT_MAX_FINDINGS,
    show_severity: bool = False,
) -> str:
    """Return the message for `findings`, or an empty string when there are none.

    Findings are sorted by severity (most serious first), then by file and line. At most
    `limit` are listed (configurable in #22; None lists all); the rest are summarized as
    "+N more". `show_severity` adds `[high]` before each rule, for people reading a manual
    scan (#27); the hook leaves it out to save tokens.
    """
    ordered = sorted(
        findings, key=lambda f: (-f.severity, display_path(f.file, root), f.line, f.rule_id)
    )
    if not ordered:
        return ""
    count = len(ordered)
    limit = count if limit is None else max(1, limit)
    lines = [f"zero-token-guard found {count} problem{'' if count == 1 else 's'}:"]
    lines += [format_finding(finding, root, show_severity) for finding in ordered[:limit]]
    if count > limit:
        lines.append(f"+{count - limit} more")
    return "\n".join(lines) + "\n"


def format_finding(finding: Finding, root: Path | None = None, show_severity: bool = False) -> str:
    """One line: `file:line  RULE-ID title (CWE-XX)  fix hint`."""
    rule = _one_line(f"{finding.rule_id} {finding.title}")
    if show_severity:
        rule = f"[{finding.severity}] {rule}"
    if finding.cwe:
        rule += f" ({_one_line(finding.cwe)})"
    line = f"{display_path(finding.file, root)}:{finding.line}  {rule}"
    hint = _one_line(finding.fix_hint)
    return f"{line}  {hint}" if hint else line


def display_path(path: Path, root: Path | None = None) -> str:
    """The path relative to the project root when possible, always with forward slashes."""
    if root is not None:
        try:
            return path.relative_to(root).as_posix()
        except ValueError:
            pass
    return path.as_posix()


def _one_line(text: str) -> str:
    """Collapse whitespace so a rule's text can never break the one-line-per-finding format."""
    return " ".join(text.split())
