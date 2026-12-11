"""Rules for encryption and certificates.

- ZTG-PY-004 TLS certificate checks turned off (`verify=False`, unverified SSL contexts).
- ZTG-PY-023 An SSH client that accepts any server: Paramiko with `AutoAddPolicy` or
  `WarningPolicy`.
- ZTG-PY-030 A token, code or salt made with `random`, whose next values can be guessed from a
  few of them: `token = "".join(random.choice(string.ascii_letters) for _ in range(32))`.
"""

from __future__ import annotations

import ast

from zero_token_guard.detectors.common.names import is_unguessable_name
from zero_token_guard.detectors.python.context import Context
from zero_token_guard.detectors.python.nodes import is_constant, keyword_value, name_of, owner_of
from zero_token_guard.detectors.python.rule import python_rule

TLS_RULE = python_rule(
    "ZTG-PY-004",
    "TLS certificate verification disabled",
    "CWE-295",
    "A07",
    "keep certificate verification on; pass verify='path/to/ca.pem' for a private CA",
    "Transport_Layer_Security_Cheat_Sheet",
)

SSH_RULE = python_rule(
    "ZTG-PY-023",
    "SSH client that accepts any server",
    "CWE-295",
    "A07",
    "use client.load_system_host_keys() with paramiko.RejectPolicy()",
    "Transport_Layer_Security_Cheat_Sheet",
)

RANDOM_RULE = python_rule(
    "ZTG-PY-030",
    "Token made with a predictable generator",
    "CWE-338",
    "A04",
    "use the secrets module: secrets.token_urlsafe(32), or secrets.randbelow for a number",
    "Cryptographic_Storage_Cheat_Sheet",
)

#: Functions of `random` (and of `numpy.random`) that give numbers or pick from a list.
RANDOM_NUMBERS = frozenset(
    {"random", "randint", "randrange", "getrandbits", "uniform", "randbytes"}
)
RANDOM_PICKS = frozenset({"choice", "choices", "sample", "shuffle"})
#: They accept a server that nobody has seen before, so an attacker can take its place.
OPEN_POLICIES = frozenset({"AutoAddPolicy", "WarningPolicy"})
HTTP_FUNCTIONS = frozenset(
    {
        "get", "post", "put", "patch", "delete", "head", "options", "request", "send",
        "Client", "AsyncClient", "Session", "stream", "urlopen",
    }
)  # fmt: skip


def check_assignment(node: ast.Assign, target: ast.expr, context: Context) -> None:
    if is_unguessable_name(name_of(target)) and _predictable(node.value, context):
        if not context.in_non_production_file():
            context.report(RANDOM_RULE, node)


def check_return(node: ast.Return, context: Context) -> None:
    """`def make_reset_token(): return "".join(random.choice(...))`"""
    function = context.scopes[-1].function
    name = getattr(function, "name", "")
    if name and is_unguessable_name(name) and node.value is not None:
        if _predictable(node.value, context) and not context.in_non_production_file():
            context.report(RANDOM_RULE, node)


def _predictable(node: ast.AST, context: Context) -> bool:
    """A call of `random` that makes a number, or that picks letters: in a game or a test of
    language models, `random.choice(words)` picks something that is not secret."""
    for child in ast.walk(node):
        if not isinstance(child, ast.Call):
            continue
        name, owner = name_of(child.func), owner_of(child.func)
        if owner != "random" and not (owner == "" and "random" in context.modules):
            continue
        if name in RANDOM_NUMBERS:
            return True
        if name in RANDOM_PICKS and child.args and _letters(child.args[0], context):
            return True
    return False


def _letters(node: ast.AST, context: Context) -> bool:
    """`string.ascii_letters + string.digits`, `"0123456789"`, `ALPHABET`."""
    if isinstance(node, ast.Name):
        return any(_letters(value, context) for value in context.values_of(node.id))
    if isinstance(node, ast.BinOp):
        return _letters(node.left, context) or _letters(node.right, context)
    if isinstance(node, ast.Attribute):
        return owner_of(node) == "string" or name_of(node.value) == "string"
    return isinstance(node, ast.Constant) and isinstance(node.value, str)


def check_call(node: ast.Call, name: str, owner: str, context: Context) -> None:
    if is_constant(keyword_value(node, "verify"), False) and name in HTTP_FUNCTIONS:
        context.report(TLS_RULE, node)
    elif name == "set_missing_host_key_policy" and node.args:
        policy = node.args[0]
        if name_of(policy.func if isinstance(policy, ast.Call) else policy) in OPEN_POLICIES:
            context.report(SSH_RULE, node)
    elif name == "_create_unverified_context" and owner == "ssl":
        context.report(TLS_RULE, node)
