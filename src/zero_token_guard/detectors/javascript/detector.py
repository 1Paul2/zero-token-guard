"""The detector for JavaScript and TypeScript (issue #19): it reads the file and calls the rules.

A new rule goes in the file of its family, not here: `find` gives each rule that matches, and
where.
"""

from __future__ import annotations

import bisect
import re

from zero_token_guard.detectors.base import Detector, SourceFile
from zero_token_guard.detectors.common.views import Views
from zero_token_guard.detectors.javascript import (
    access,
    auth,
    crypto,
    injection,
    leaks,
    objects,
    redirects,
    sql,
    system,
    web,
)
from zero_token_guard.detectors.javascript.lexer import tokenize
from zero_token_guard.detectors.javascript.rule import DETECTOR_NAME
from zero_token_guard.findings import Finding

JS_EXTENSIONS = frozenset({".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"})
FAMILIES = (injection, sql, objects, web, redirects, auth, access, crypto, leaks, system)


class JavaScriptRulesDetector(Detector):
    name = DETECTOR_NAME
    extensions = JS_EXTENSIONS

    def scan(self, source: SourceFile) -> list[Finding]:
        views = Views.of(source.text, tokenize(source.text), source.path)
        line_starts = [0] + [m.end() for m in re.finditer("\n", source.text)]
        findings: list[Finding] = []
        for family in FAMILIES:
            for rule, offset in family.find(views):
                line = bisect.bisect_right(line_starts, offset)
                if not any(f.rule_id == rule.rule_id and f.line == line for f in findings):
                    findings.append(rule.finding(source.path, line))
        findings.sort(key=lambda f: (f.line, f.rule_id))
        return findings
