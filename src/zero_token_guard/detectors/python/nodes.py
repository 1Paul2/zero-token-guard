"""Small questions about the nodes of a Python syntax tree."""

from __future__ import annotations

import ast


def name_of(node: ast.AST) -> str:
    """`subprocess.run` -> "run", `eval` -> "eval", anything else -> ""."""
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Name):
        return node.id
    return ""


def owner_of(node: ast.AST) -> str:
    """`subprocess.run` -> "subprocess", `a.b.run` -> "b", `run` -> ""."""
    if isinstance(node, ast.Attribute):
        return name_of(node.value)
    return ""


def name_chain(node: ast.AST) -> list[str]:
    """`request.args.get("f")` -> ["request", "args", "get"]; `self.request.GET["f"]` ->
    ["self", "request", "GET"]. Empty when the chain does not start with a name."""
    names: list[str] = []
    while True:
        if isinstance(node, ast.Attribute):
            names.append(node.attr)
            node = node.value
        elif isinstance(node, ast.Subscript):
            node = node.value
        elif isinstance(node, ast.Call):
            node = node.func
        elif isinstance(node, ast.Name):
            names.append(node.id)
            return names[::-1]
        else:
            return []


def keyword_value(call: ast.Call, name: str) -> ast.expr | None:
    for keyword in call.keywords:
        if keyword.arg == name:
            return keyword.value
    return None


def is_constant(node: ast.AST | None, value: object = ...) -> bool:
    if not isinstance(node, ast.Constant):
        return False
    return value is ... or node.value is value


def is_on(node: ast.AST | None) -> bool:
    """`True` or `1` written in the code (`debug=True`, `debug=1`)."""
    return isinstance(node, ast.Constant) and node.value in (True, 1) and node.value is not False


def imported_modules(tree: ast.Module) -> set[str]:
    """`import flask`, `from flask.views import ...` anywhere in the module -> {"flask"}."""
    found = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found |= {alias.name.split(".")[0] for alias in node.names}
        elif isinstance(node, ast.ImportFrom) and not node.level:
            found.add((node.module or "").split(".")[0])
    return found
