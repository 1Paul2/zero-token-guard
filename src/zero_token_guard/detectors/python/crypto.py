"""Rules for encryption and certificates.

- ZTG-PY-004 TLS certificate checks turned off (`verify=False`, unverified SSL contexts).
"""

from __future__ import annotations

import ast

from zero_token_guard.detectors.python.context import Context
from zero_token_guard.detectors.python.nodes import is_constant, keyword_value
from zero_token_guard.detectors.python.rule import python_rule

TLS_RULE = python_rule(
    "ZTG-PY-004",
    "TLS certificate verification disabled",
    "CWE-295",
    "A07",
    "keep certificate verification on; pass verify='path/to/ca.pem' for a private CA",
    "Transport_Layer_Security_Cheat_Sheet",
)

HTTP_FUNCTIONS = frozenset(
    {
        "get", "post", "put", "patch", "delete", "head", "options", "request", "send",
        "Client", "AsyncClient", "Session", "stream", "urlopen",
    }
)  # fmt: skip


def check_call(node: ast.Call, name: str, owner: str, context: Context) -> None:
    if is_constant(keyword_value(node, "verify"), False) and name in HTTP_FUNCTIONS:
        context.report(TLS_RULE, node)
    elif name == "_create_unverified_context" and owner == "ssl":
        context.report(TLS_RULE, node)
