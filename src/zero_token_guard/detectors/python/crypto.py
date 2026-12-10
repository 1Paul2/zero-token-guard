"""Rules for encryption and certificates.

- ZTG-PY-004 TLS certificate checks turned off (`verify=False`, unverified SSL contexts).
- ZTG-PY-023 An SSH client that accepts any server: Paramiko with `AutoAddPolicy` or
  `WarningPolicy`.
"""

from __future__ import annotations

import ast

from zero_token_guard.detectors.python.context import Context
from zero_token_guard.detectors.python.nodes import is_constant, keyword_value, name_of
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

#: They accept a server that nobody has seen before, so an attacker can take its place.
OPEN_POLICIES = frozenset({"AutoAddPolicy", "WarningPolicy"})
HTTP_FUNCTIONS = frozenset(
    {
        "get", "post", "put", "patch", "delete", "head", "options", "request", "send",
        "Client", "AsyncClient", "Session", "stream", "urlopen",
    }
)  # fmt: skip


def check_call(node: ast.Call, name: str, owner: str, context: Context) -> None:
    if is_constant(keyword_value(node, "verify"), False) and name in HTTP_FUNCTIONS:
        context.report(TLS_RULE, node)
    elif name == "set_missing_host_key_policy" and node.args:
        policy = node.args[0]
        if name_of(policy.func if isinstance(policy, ast.Call) else policy) in OPEN_POLICIES:
            context.report(SSH_RULE, node)
    elif name == "_create_unverified_context" and owner == "ssl":
        context.report(TLS_RULE, node)
