"""Rules for files of the computer: temporary ones, and who may change them.

- ZTG-PY-024 `tempfile.mktemp()`, which gives a name but does not create the file, so another
  program can create it first.
- ZTG-PY-025 A file or folder that any user of the computer can change: `os.chmod(path, 0o777)`.
"""

from __future__ import annotations

import ast

from zero_token_guard.detectors.python.context import Context
from zero_token_guard.detectors.python.nodes import keyword_value, name_of
from zero_token_guard.detectors.python.rule import python_rule

TEMPORARY_RULE = python_rule(
    "ZTG-PY-024",
    "Unsafe temporary file",
    "CWE-377",
    "A01",
    "use tempfile.NamedTemporaryFile or tempfile.mkstemp, which create the file too",
    "File_Upload_Cheat_Sheet",
)
PERMISSIONS_RULE = python_rule(
    "ZTG-PY-025",
    "File that any user can change",
    "CWE-732",
    "A01",
    "give only the permissions that are needed, e.g. 0o640 for a file or 0o750 for a folder",
    "Authorization_Cheat_Sheet",
)

#: Others may write, and the bit of shared folders such as /tmp (only the owner deletes).
OTHERS_WRITE, SHARED_FOLDER = 0o002, 0o1000
OTHERS_WRITE_NAMES = frozenset({"S_IWOTH", "S_IRWXO"})


def check_call(node: ast.Call, name: str, owner: str, context: Context) -> None:
    if name == "mktemp" and (owner == "tempfile" or not owner and "tempfile" in context.modules):
        if not context.in_non_production_file():
            context.report(TEMPORARY_RULE, node)
    elif name in {"chmod", "fchmod"} and isinstance(node.func, ast.Attribute):
        # `os.chmod(path, mode)` and `path.chmod(mode)`
        mode = keyword_value(node, "mode") or (node.args[-1] if node.args else None)
        if _others_write(mode) and not context.in_non_production_file():
            context.report(PERMISSIONS_RULE, node)


def _others_write(mode: ast.AST | None) -> bool:
    if isinstance(mode, ast.Constant) and type(mode.value) is int:
        return bool(mode.value & OTHERS_WRITE) and not mode.value & SHARED_FOLDER
    if isinstance(mode, ast.BinOp) and isinstance(mode.op, ast.BitOr):
        return _others_write(mode.left) or _others_write(mode.right)
    return mode is not None and name_of(mode) in OTHERS_WRITE_NAMES
