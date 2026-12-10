"""Rules for input that runs as code or as a command.

- ZTG-JS-001 `eval(...)` / `new Function(...)` on anything but a string literal.
- ZTG-JS-003 `child_process` `exec`/`execSync` with a template string or `+` concatenation.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from zero_token_guard.detectors.common.views import Views
from zero_token_guard.detectors.javascript.rule import js_rule
from zero_token_guard.detectors.javascript.values import built_string, is_constant_value
from zero_token_guard.rules import Rule

EVAL_RULE = js_rule(
    "ZTG-JS-001",
    "Code injection with eval/Function",
    "CWE-95",
    "A05",
    "parse data with JSON.parse or map the input to allowed functions; never run strings",
    "Injection_Prevention_Cheat_Sheet",
)
EXEC_RULE = js_rule(
    "ZTG-JS-003",
    "OS command injection",
    "CWE-78",
    "A05",
    "use execFile or spawn with an array of arguments instead of exec with a built string",
    "OS_Command_Injection_Defense_Cheat_Sheet",
)

EVAL_CALL = re.compile(r"(?<![\w$.])(?:eval|new\s+Function)\s*\(")
CHILD_PROCESS_IMPORT = re.compile(
    r"""(?:(?:const|let|var)\s+(?P<alias>[\w$]+)\s*=\s*require\(\s*['"](?:node:)?child_process['"]\s*\)"""
    r"""|import\s+(?:\*\s+as\s+)?(?P<alias2>[\w$]+)\s+from\s+['"](?:node:)?child_process['"]"""
    r"""|(?P<destructured>\{[^}]*\})\s*=\s*require\(\s*['"](?:node:)?child_process['"]\s*\)"""
    r"""|import\s*(?P<named>\{[^}]*\})\s*from\s+['"](?:node:)?child_process['"])"""
)
DIRECT_REQUIRE_EXEC = re.compile(
    r"""require\(\s*['"](?:node:)?child_process['"]\s*\)\s*\.\s*exec(?:Sync)?\s*\("""
)


def find(views: Views) -> Iterator[tuple[Rule, int]]:
    for match in EVAL_CALL.finditer(views.code):
        if not is_constant_value(views, match.end(), ")"):
            yield EVAL_RULE, match.start()

    for call in _child_process_calls(views.text, views.code):
        if built_string(views, call.end()):
            yield EXEC_RULE, call.start()


def _child_process_calls(text: str, code: str) -> list[re.Match[str]]:
    """Calls of `exec` / `execSync` that come from `child_process` (imports are read in
    `text`, where module names are still visible; calls are found in `code`)."""
    owners: set[str] = {"child_process"}
    bare: set[str] = set()
    for match in CHILD_PROCESS_IMPORT.finditer(text):
        alias = match.group("alias") or match.group("alias2")
        if alias:
            owners.add(alias)
        names = match.group("destructured") or match.group("named") or ""
        for part in names.strip("{}").split(","):
            pieces = part.replace(":", " as ").split(" as ")
            original, local = pieces[0].strip(), pieces[-1].strip()
            if original in {"exec", "execSync"} and local:
                bare.add(local)
    patterns = []
    if owners:
        alternatives = "|".join(re.escape(o) for o in sorted(owners))
        patterns.append(rf"(?<![\w$.])(?:{alternatives})\s*\.\s*exec(?:Sync)?\s*\(")
    if bare:
        alternatives = "|".join(re.escape(b) for b in sorted(bare))
        patterns.append(rf"(?<![\w$.])(?:{alternatives})\s*\(")
    calls = list(re.finditer("|".join(patterns), code))
    # `require("child_process").exec(...)`: the module name is only visible in `text`.
    return calls + list(DIRECT_REQUIRE_EXEC.finditer(text))
