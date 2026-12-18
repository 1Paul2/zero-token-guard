"""The detector for JavaScript and TypeScript (issue #19): it reads the file and calls the rules.

A new rule goes in the file of its family, not here: `find` gives each rule that matches, and
where.
"""

from __future__ import annotations

import bisect
import re
from pathlib import Path

from zero_token_guard.detectors.base import NODE_SCRIPT, Detector, SourceFile, is_script_of
from zero_token_guard.detectors.common.views import Views
from zero_token_guard.detectors.javascript import (
    access,
    auth,
    crypto,
    injection,
    leaks,
    objects,
    redirects,
    regexes,
    settings,
    sql,
    system,
    transport,
    web,
    webhooks,
)
from zero_token_guard.detectors.javascript.embedded import EMBEDDED_EXTENSIONS, code_of
from zero_token_guard.detectors.javascript.helpers import helpers
from zero_token_guard.detectors.javascript.lexer import tokenize
from zero_token_guard.detectors.javascript.request import MODEL_INPUT, carries_input, input_names
from zero_token_guard.detectors.javascript.rule import DETECTOR_NAME
from zero_token_guard.detectors.javascript.values import with_templates
from zero_token_guard.findings import Finding

JS_EXTENSIONS = frozenset({".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts"})
FAMILIES = (
    injection, sql, objects, web, redirects, auth, access, crypto, leaks, regexes, settings,
    system, transport, webhooks,
)  # fmt: skip


class JavaScriptRulesDetector(Detector):
    name = DETECTOR_NAME
    extensions = JS_EXTENSIONS | EMBEDDED_EXTENSIONS

    # Correccion - Poll: also reads Node scripts without an extension, such as bin/deploy (#199)
    def handles(self, path: Path) -> bool:
        return super().handles(path) or not path.suffix

    # Correccion - Poll: also reads the scripts of .vue, .svelte, .astro and .html files (#154)
    # Correccion - Poll: dice cuando el valor es un argumento que escribe un modelo de IA (#207)
    def scan(self, source: SourceFile) -> list[Finding]:
        if not source.path.suffix and not is_script_of(source.path, source.text, NODE_SCRIPT):
            return []
        text = source.text
        suffix = source.path.suffix.casefold()
        if suffix in EMBEDDED_EXTENSIONS:
            text = code_of(text, suffix)
            if not text.strip():
                return []
        views = Views.of(text, tokenize(text), source.path)
        line_starts = [0] + [m.end() for m in re.finditer("\n", text)]
        findings: list[Finding] = []
        for family in FAMILIES:
            for rule, offset in family.find(views):
                line = bisect.bisect_right(line_starts, offset)
                if not any(f.rule_id == rule.rule_id and f.line == line for f in findings):
                    if _from_model(views, line_starts, line):
                        findings.append(rule.finding_from_model(source.path, line))
                    else:
                        findings.append(rule.finding(source.path, line))
        for helper in helpers(views, lambda offset: bisect.bisect_right(line_starts, offset)):
            for family in FAMILIES:
                for rule, offset in family.find(helper.views):
                    original = helper.file_offset(offset)
                    if original is None:
                        continue
                    line = bisect.bisect_right(line_starts, original)
                    if any(f.rule_id == rule.rule_id and f.line == line for f in findings):
                        continue
                    if not helper.name:  # a function that an AI model calls (#207)
                        findings.append(rule.finding_from_model(source.path, line))
                    else:
                        message = (
                            f"{rule.title}: the value is input passed to {helper.name}() "
                            f"on line {helper.call_line}"
                        )
                        findings.append(rule.finding(source.path, line, message))
        findings.sort(key=lambda f: (f.line, f.rule_id))
        return findings


def _from_model(views: Views, line_starts: list[int], line: int) -> bool:
    """The reported line holds the answer of an AI model, directly or through a variable."""
    if not MODEL_INPUT.search(views.code):
        return False
    end = line_starts[line] if line < len(line_starts) else len(views.code)
    code = with_templates(views, line_starts[line - 1], end)
    return carries_input(code, input_names(views, MODEL_INPUT), source=MODEL_INPUT)
