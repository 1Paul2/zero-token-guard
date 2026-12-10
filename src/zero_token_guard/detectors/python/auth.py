"""Rules for passwords, sessions and permissions.

- ZTG-PY-014 A password stored with a fast hash (`hashlib.md5(password.encode())`, also SHA-256
  and SHA-512), bcrypt with few rounds, or PBKDF2 with few iterations. Files, ETags and calls
  with `usedforsecurity=False` are not reported.
"""

from __future__ import annotations

import ast

from zero_token_guard.detectors.common.names import PROTOCOL_NAME, is_password_name
from zero_token_guard.detectors.python.context import Context
from zero_token_guard.detectors.python.nodes import is_constant, keyword_value, name_of
from zero_token_guard.detectors.python.rule import python_rule

PASSWORD_RULE = python_rule(
    "ZTG-PY-014",
    "Password stored with a fast hash",
    "CWE-916",
    "A04",
    "use a slow hash made for passwords: argon2-cffi, bcrypt (12 rounds) or hashlib.scrypt",
    "Password_Storage_Cheat_Sheet",
)

OLD_HASHES = frozenset({"md5", "sha1"})
FAST_HASHES = OLD_HASHES | {
    "sha224", "sha256", "sha384", "sha512", "sha3_224", "sha3_256", "sha3_384", "sha3_512",
    "blake2b", "blake2s",
}  # fmt: skip
#: Functions that store a password well. SHA-256 before bcrypt is a known way to accept long
#: passwords, so it is not reported next to one of these.
SLOW_HASHES = frozenset(
    {"hashpw", "checkpw", "scrypt", "pbkdf2_hmac", "PasswordHasher", "Argon2id"}
)
#: Minimum that OWASP accepts for bcrypt, and far below what it asks for PBKDF2 (600,000).
BCRYPT_ROUNDS = 10
PBKDF2_ITERATIONS = 100_000


def check_call(node: ast.Call, name: str, owner: str, context: Context) -> None:
    if name == "update" and isinstance(node.func, ast.Attribute):  # `h = md5()`, `h.update(...)`
        hashes = _values(node.func.value, context)
    else:
        hashes = [node]
    values = node.args[1:] if name == "new" else node.args
    if any(_mentions_password(value) for value in values):
        weak = any(_weak_hash(made, context) for made in hashes if isinstance(made, ast.Call))
        if weak and not context.has_name(PROTOCOL_NAME):
            context.report(PASSWORD_RULE, node)

    if name == "gensalt":
        few = _number(_argument(node, 0, "rounds"), context) < BCRYPT_ROUNDS
    elif name == "pbkdf2_hmac":
        few = _number(_argument(node, 3, "iterations"), context) < PBKDF2_ITERATIONS
    else:
        few = False
    if few and not context.in_non_production_file():
        context.report(PASSWORD_RULE, node)


def _weak_hash(node: ast.Call, context: Context) -> bool:
    """`hashlib.md5(...)`, `sha256(...)` imported from it, `hashlib.new("md5", ...)`."""
    name = name_of(node.func)
    if isinstance(node.func, ast.Attribute):
        if name_of(node.func.value) != "hashlib":
            return False
        if name == "new" and node.args and isinstance(node.args[0], ast.Constant):
            name = str(node.args[0].value).casefold().replace("-", "")
    elif "hashlib" not in context.modules:
        return False
    if name not in FAST_HASHES or is_constant(keyword_value(node, "usedforsecurity"), False):
        return False
    if name == "sha1" and context.mentions("pwned"):
        return False  # the service that looks for leaked passwords asks for SHA-1
    return name in OLD_HASHES or not SLOW_HASHES & context.called_names()


def _mentions_password(node: ast.AST) -> bool:
    """`password.encode()`, `salt + user.password`, `form["password"]`."""
    for child in ast.walk(node):
        if isinstance(child, ast.Name | ast.Attribute) and is_password_name(name_of(child)):
            return True
        if isinstance(child, ast.Subscript) and isinstance(child.slice, ast.Constant):
            if is_password_name(str(child.slice.value)):
                return True
    return False


def _values(node: ast.AST, context: Context) -> list[ast.expr]:
    return context.values_of(node.id) if isinstance(node, ast.Name) else [node]


def _argument(node: ast.Call, index: int, name: str) -> ast.expr | None:
    return node.args[index] if len(node.args) > index else keyword_value(node, name)


def _number(node: ast.expr | None, context: Context) -> float:
    """The number written in the code, also in a constant; infinity when it is not known."""
    numbers = [
        value.value
        for value in (_values(node, context) if node is not None else [])
        if isinstance(value, ast.Constant) and type(value.value) is int
    ]
    return max(numbers, default=float("inf"))
