"""Inline ignore comments and finding fingerprints.

Accepted risks are marked in the code itself, on the flagged line or the line above, naming
the rule ID or the CWE (several can be listed, separated by commas):

    cursor.execute(query)  # ztg-ignore: CWE-89
    // ztg-ignore: ZTG-JS-002, CWE-79
    element.innerHTML = trustedHtml;

The rule or CWE must always be named: a bare `ztg-ignore` silences nothing, so an ignore
comment never hides problems it was not written for.
"""

from __future__ import annotations

import hashlib
import os
import re
from collections.abc import Iterable, Sequence
from dataclasses import replace

from zero_token_guard.findings import Finding

IGNORE_DIRECTIVE = re.compile(
    r"ztg-ignore\s*:\s*([A-Za-z0-9_\-]+(?:\s*,\s*[A-Za-z0-9_\-]+)*)", re.IGNORECASE
)


def ignored_ids(line: str) -> set[str]:
    """Rule IDs / CWEs named in `ztg-ignore:` comments on `line` (casefolded)."""
    ids: set[str] = set()
    for match in IGNORE_DIRECTIVE.finditer(line):
        ids.update(part.strip().casefold() for part in match.group(1).split(","))
    return ids


def is_ignored(finding: Finding, lines: Sequence[str]) -> bool:
    """True if the flagged line or the line above names this finding's rule ID or CWE."""
    wanted = {finding.rule_id.casefold()}
    if finding.cwe:
        wanted.add(finding.cwe.casefold())
    for number in (finding.line, finding.line - 1):
        if 1 <= number <= len(lines) and wanted & ignored_ids(lines[number - 1]):
            return True
    return False


# Correccion - Poll: un nombre de Linux que no es UTF-8 ya no detiene la revision
def fingerprint(finding: Finding, lines: Sequence[str]) -> str:
    """A stable ID for "this problem in this file", independent of the line number.

    Only a hash is kept, so the flagged code (which may hold a secret) is never stored.
    """
    text = lines[finding.line - 1] if 1 <= finding.line <= len(lines) else ""
    parts = (finding.rule_id, os.path.normcase(str(finding.file)), " ".join(text.split()))
    # A Linux file name that is not valid UTF-8 cannot be encoded as it is.
    return hashlib.sha256("\0".join(parts).encode("utf-8", "backslashreplace")).hexdigest()


def finalize(findings: Iterable[Finding], lines: Sequence[str]) -> list[Finding]:
    """Drop findings silenced by an ignore comment and set the fingerprint of the others."""
    kept = []
    for finding in findings:
        if not isinstance(finding, Finding) or is_ignored(finding, lines):
            continue
        kept.append(replace(finding, fingerprint=fingerprint(finding, lines)))
    return kept
