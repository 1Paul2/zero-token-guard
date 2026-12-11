"""Rules for encryption and certificates.

- ZTG-JS-005 TLS checks off: `rejectUnauthorized: false`, `NODE_TLS_REJECT_UNAUTHORIZED=0`.
- ZTG-JS-025 A token, code or salt made with `Math.random()`, whose next values can be guessed
  from a few of them.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from zero_token_guard.detectors.common.files import for_development
from zero_token_guard.detectors.common.names import is_unguessable_name
from zero_token_guard.detectors.common.views import Views
from zero_token_guard.detectors.javascript.rule import js_rule
from zero_token_guard.rules import Rule

TLS_RULE = js_rule(
    "ZTG-JS-005",
    "TLS certificate verification disabled",
    "CWE-295",
    "A07",
    "keep rejectUnauthorized: true; pass a private CA with the ca option instead",
    "Transport_Layer_Security_Cheat_Sheet",
)

RANDOM_RULE = js_rule(
    "ZTG-JS-025",
    "Token made with a predictable generator",
    "CWE-338",
    "A04",
    "use crypto.randomUUID(), or crypto.randomBytes(32).toString('base64url')",
    "Cryptographic_Storage_Cheat_Sheet",
)

MATH_RANDOM = re.compile(r"(?<![\w$.])Math\s*\.\s*random\s*\(")
#: What the statement gives its value to: `const token =`, `this.resetCode =`, `otp:`.
TARGET = re.compile(
    r"(?:^|[;{}(,\n])\s*(?:(?:export\s+)?(?:const|let|var)\s+)?(?:[\w$]+\s*\.\s*)*"
    r"(?P<name>[\w$]+)\s*(?::\s*[\w$<>\[\]]+\s*)?[:=](?![=>])[^;{}]*$"
)
RETURN = re.compile(r"(?:^|[;{}\n])\s*return\b[^;{}]*$")
#: `function resetToken(`, `const makeOtp = (`, `generateToken() {`.
FUNCTION_NAME = re.compile(
    r"(?:\bfunction\s+(?P<a>[\w$]+)\s*\(|\b(?P<b>[\w$]+)\s*=\s*(?:async\s*)?(?:function\b|\([^()]*\)\s*=>)"
    r"|^\s*(?:async\s+)?(?P<c>[\w$]+)\s*\([^()]*\)\s*\{)",
    re.MULTILINE,
)
TLS_OFF = re.compile(
    r"\brejectUnauthorized\s*:\s*false\b"
    r"|NODE_TLS_REJECT_UNAUTHORIZED['\"]?\s*\]?\s*=\s*['\"]?0\b"
    r"|NODE_TLS_REJECT_UNAUTHORIZED=0"
)


def find(views: Views) -> Iterator[tuple[Rule, int]]:
    for match in TLS_OFF.finditer(views.text):
        yield TLS_RULE, match.start()
    if for_development(views.path):
        return
    for match in MATH_RANDOM.finditer(views.code):
        if _gives_a_secret(views.code, match.start()):
            yield RANDOM_RULE, match.start()


def _gives_a_secret(code: str, position: int) -> bool:
    """The statement keeps the value in a name like `token`, or returns it from a function with
    such a name. Colors, delays, games and React keys have other names."""
    before = code[max(0, position - 300) : position]
    target = TARGET.search(before)
    if target:
        return is_unguessable_name(target.group("name"))
    if not RETURN.search(before) and not before.rstrip().endswith("=>"):
        return False
    names = [
        m.group("a") or m.group("b") or m.group("c")
        for m in FUNCTION_NAME.finditer(code, 0, position)
    ]
    return bool(names) and is_unguessable_name(names[-1])
