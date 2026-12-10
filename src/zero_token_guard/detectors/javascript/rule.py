"""How the rules for JavaScript and TypeScript are registered."""

from __future__ import annotations

from zero_token_guard.findings import Severity
from zero_token_guard.rules import Rule, register

DETECTOR_NAME = "javascript"


def js_rule(rule_id, title, cwe, owasp, fix_hint, cheat_sheet, severity=Severity.HIGH) -> Rule:
    return register(
        Rule(rule_id, title, severity, cwe, owasp, fix_hint, cheat_sheet, DETECTOR_NAME)
    )
