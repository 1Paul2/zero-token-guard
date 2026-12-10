"""The compact message Claude receives when there are findings.

Every token in this message is paid for, so it is as short as possible while still saying
where the problem is and how to fix it:

    zero-token-guard found 2 problems:
    src/db.py:42  ZTG-PY-001 SQL injection (CWE-89)  use parameterized queries
    app.py:7  ZTG-SEC-003 AWS access key (CWE-798)  read the key from an environment variable

The message is built only from the rule's fixed text (ID, title, CWE, fix hint) and the
location. It never includes `Finding.message` or the matched code, so it cannot contain a
secret or personal data found in the file.

The name of the file is the only text in it that somebody else chose. The agent trusts this
message, so a name must not be able to add lines to it or hide characters: see `one_line`.
"""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path

from zero_token_guard.findings import Finding

DEFAULT_MAX_FINDINGS = 5

#: A longer path is cut at the start: its end has the name of the file.
MAX_PATH_LENGTH = 200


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
    rule = one_line(f"{finding.rule_id} {finding.title}")
    if show_severity:
        rule = f"[{finding.severity}] {rule}"
    if finding.cwe:
        rule += f" ({one_line(finding.cwe)})"
    line = f"{display_path(finding.file, root)}:{finding.line}  {rule}"
    hint = one_line(finding.fix_hint)
    return f"{line}  {hint}" if hint else line


# Correccion - Poll: el nombre de un archivo ya no puede agregar lineas al mensaje
def display_path(path: Path, root: Path | None = None) -> str:
    """The path relative to the project root when possible, always with forward slashes, in one
    line and with a limited length."""
    if root is not None:
        try:
            path = path.relative_to(root)
        except ValueError:
            pass
    shown = visible(path.as_posix())
    return shown if len(shown) <= MAX_PATH_LENGTH else "..." + shown[3 - MAX_PATH_LENGTH :]


def one_line(text: str) -> str:
    """`text` in one line, so it can never break the one-line-per-finding format."""
    return visible(" ".join(text.split()))


def visible(text: str) -> str:
    """`text` with every character that is not printable written as an escape (`\\n`, `\\x1b`,
    `\\u202e`): line breaks, terminal codes, marks that change the direction of the text, and
    the bytes of a Linux file name that are not valid UTF-8, which cannot be written as they are."""
    if text.isprintable():
        return text
    return "".join(c if c.isprintable() else ascii(c)[1:-1] for c in text)
