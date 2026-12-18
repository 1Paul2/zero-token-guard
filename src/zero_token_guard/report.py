"""`scan --format json` and `scan --format sarif`: findings for other tools (issue #123).

Both formats are built only from the fixed text of each rule (ID, title, CWE, OWASP category,
fix hint, links) and the place of the finding, like the text for people. `Finding.message`
is never written, so no format can carry a secret or the code that was matched (#14).

SARIF 2.1.0 is the format of GitHub code scanning: `github/codeql-action/upload-sarif` shows
the findings in the Security tab of the repository.
"""

from __future__ import annotations

import json
import string
from collections.abc import Sequence
from pathlib import Path

from zero_token_guard import __version__
from zero_token_guard.findings import Finding, Severity
from zero_token_guard.formatter import display_path
from zero_token_guard.rules import Rule, get_rule

TOOL = "zero-token-guard"
HOME = "https://github.com/1Paul2/zero-token-guard"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
#: Version of the JSON document, raised when a field changes meaning or goes away.
JSON_VERSION = 1

#: SARIF level and GitHub's `security-severity` (0 to 10) of each severity.
LEVELS = {
    Severity.CRITICAL: ("error", "9.5"),
    Severity.HIGH: ("error", "8.0"),
    Severity.MEDIUM: ("warning", "5.5"),
    Severity.LOW: ("note", "3.0"),
}


def ordered(findings: Sequence[Finding], root: Path | None) -> list[Finding]:
    """Most serious first, then by file and line: the order of the text for people."""
    return sorted(
        findings, key=lambda f: (-f.severity, display_path(f.file, root), f.line, f.rule_id)
    )


def to_json(findings: Sequence[Finding], root: Path | None = None) -> str:
    """One object with the tool and a list of findings, each with its rule and place."""
    document = {
        "version": JSON_VERSION,
        "tool": {"name": TOOL, "version": __version__},
        "findings": [_json_finding(finding, root) for finding in ordered(findings, root)],
    }
    return json.dumps(document, indent=2, ensure_ascii=False) + "\n"


def _json_finding(finding: Finding, root: Path | None) -> dict[str, object]:
    rule = _rule(finding)
    return {
        "rule_id": finding.rule_id,
        "title": finding.title,
        "severity": str(finding.severity),
        "cwe": finding.cwe,
        "owasp": rule.owasp if rule else None,
        "file": display_path(finding.file, root),
        "line": finding.line,
        "fix_hint": finding.fix_hint,
        "help_url": rule.cheat_sheet_url if rule else None,
        "fingerprint": finding.fingerprint or None,
    }


def to_sarif(findings: Sequence[Finding], root: Path | None = None) -> str:
    """A SARIF 2.1.0 log with one run: the rules that were found, and one result per finding."""
    findings = ordered(findings, root)
    rule_ids = sorted({finding.rule_id for finding in findings})
    index = {rule_id: i for i, rule_id in enumerate(rule_ids)}
    examples = {finding.rule_id: finding for finding in reversed(findings)}
    run: dict[str, object] = {
        "tool": {
            "driver": {
                "name": TOOL,
                "version": __version__,
                "informationUri": HOME,
                "rules": [_sarif_rule(examples[rule_id]) for rule_id in rule_ids],
            }
        },
        "results": [_sarif_result(f, index[f.rule_id], root) for f in findings],
    }
    if root is not None:
        run["originalUriBaseIds"] = {"%SRCROOT%": {"uri": _folder_uri(root)}}
    log = {"$schema": SARIF_SCHEMA, "version": "2.1.0", "runs": [run]}
    return json.dumps(log, indent=2, ensure_ascii=False) + "\n"


def _sarif_rule(finding: Finding) -> dict[str, object]:
    rule = _rule(finding)
    level, score = LEVELS[rule.severity if rule else finding.severity]
    # `external/cwe/cwe-89` is how GitHub code scanning reads a CWE.
    cwe = finding.cwe and "external/cwe/" + finding.cwe.lower()
    tags = ["security"] + [tag for tag in (cwe, rule and rule.owasp_label) if tag]
    described: dict[str, object] = {
        "id": finding.rule_id,
        "name": finding.rule_id.replace("-", ""),
        "shortDescription": {"text": rule.title if rule else finding.title},
        "help": {"text": rule.fix_hint if rule else finding.fix_hint},
        "defaultConfiguration": {"level": level},
        "properties": {"tags": tags, "security-severity": score, "precision": "medium"},
    }
    if rule:
        described["helpUri"] = rule.cheat_sheet_url
    return described


def _sarif_result(finding: Finding, rule_index: int, root: Path | None) -> dict[str, object]:
    level, _ = LEVELS[finding.severity]
    cwe = f" ({finding.cwe})" if finding.cwe else ""
    result: dict[str, object] = {
        "ruleId": finding.rule_id,
        "ruleIndex": rule_index,
        "level": level,
        "message": {"text": f"{finding.title}{cwe}: {finding.fix_hint}"},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": _artifact(finding.file, root),
                    "region": {"startLine": max(1, finding.line)},
                }
            }
        ],
    }
    if finding.fingerprint:
        result["partialFingerprints"] = {"zeroTokenGuard/v1": finding.fingerprint}
    return result


def _artifact(path: Path, root: Path | None) -> dict[str, str]:
    """A path inside the project is relative to it, as GitHub expects; others are absolute."""
    if root is not None:
        try:
            relative = path.relative_to(root)
        except ValueError:
            pass
        else:
            return {"uri": quote(relative.as_posix()), "uriBaseId": "%SRCROOT%"}
    return {"uri": path.absolute().as_uri() if path.is_absolute() else quote(path.as_posix())}


#: Characters that a path keeps as they are in a URI.
URI_SAFE = frozenset(string.ascii_letters + string.digits + "-._~/")


def quote(path: str) -> str:
    """`src/my app.py` -> `src/my%20app.py`, without `urllib`, which only the modules that use
    the network may import (privacy.NETWORK_MODULES)."""
    return "".join(c if c in URI_SAFE else "".join(f"%{b:02X}" for b in c.encode()) for c in path)


def _folder_uri(root: Path) -> str:
    uri = root.absolute().as_uri()
    return uri if uri.endswith("/") else uri + "/"


def _rule(finding: Finding) -> Rule | None:
    try:
        return get_rule(finding.rule_id)
    except KeyError:
        return None
