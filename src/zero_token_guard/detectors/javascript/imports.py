"""Finds the calls of the functions of a module, whatever name they were imported with."""

from __future__ import annotations

import re
from functools import cache

from zero_token_guard.detectors.common.views import Views


@cache
def _imports(module: str) -> re.Pattern[str]:
    name = rf"""['"](?:node:)?{re.escape(module)}['"]"""
    return re.compile(
        rf"""(?:(?:const|let|var)\s+(?P<alias>[\w$]+)\s*=\s*require\(\s*{name}\s*\)"""
        rf"""|import\s+(?:\*\s+as\s+)?(?P<alias2>[\w$]+)"""
        rf"""(?:\s*,\s*(?P<named2>\{{[^}}]*\}}))?\s*from\s+{name}"""
        rf"""|(?P<destructured>\{{[^}}]*\}})\s*=\s*require\(\s*{name}\s*\)"""
        rf"""|import\s*(?P<named>\{{[^}}]*\}})\s*from\s+{name})"""
    )


# Correccion - Poll: no cuenta `require("fs").readFile(...)` escrito dentro de un texto (#207)
# Correccion - Poll: sirve para cualquier modulo, y reconoce `import jwt, { JwtPayload } from`
def module_calls(views: Views, module: str, functions: frozenset[str]) -> list[re.Match[str]]:
    """Calls of these `functions` of `module` (imports are read in `text`, where module names
    are still visible; calls are found in `code`). Each match ends after the `(`."""
    if module not in views.text:
        return []
    owners: set[str] = {module} if module.isidentifier() else set()
    bare: set[str] = set()
    for match in _imports(module).finditer(views.text):
        alias = match.group("alias") or match.group("alias2")
        if alias:
            owners.add(alias)
        names = match.group("destructured") or match.group("named") or match.group("named2") or ""
        for part in names.strip("{}").split(","):
            pieces = part.replace(":", " as ").split(" as ")
            original, local = pieces[0].strip(), pieces[-1].strip()
            if original in functions and local:
                bare.add(local)
    called = "|".join(map(re.escape, sorted(functions)))
    patterns = []
    if owners:
        alternatives = "|".join(map(re.escape, sorted(owners)))
        patterns.append(rf"(?<![\w$.])(?:{alternatives})\s*\.\s*(?:{called})\s*\(")
    if bare:
        alternatives = "|".join(map(re.escape, sorted(bare)))
        patterns.append(rf"(?<![\w$.])(?:{alternatives})\s*\(")
    calls = list(re.finditer("|".join(patterns), views.code)) if patterns else []
    # `require("child_process").exec(...)`: the module name is only visible in `text`. The same
    # words inside a string are blank in `code`.
    direct = rf"""require\(\s*['"](?:node:)?{re.escape(module)}['"]\s*\)\s*\.\s*(?:{called})\s*\("""
    written = re.finditer(direct, views.text)
    return calls + [match for match in written if not views.code[match.start()].isspace()]
