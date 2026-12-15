"""Rules for data sent without encryption (#212).

- ZTG-PY-046 A password, a token or an `Authorization` header sent to an `http://` address
  (`requests`, `httpx`, `aiohttp`), an email server that gets the password without `starttls()`,
  an FTP server that gets a password, and `telnetlib`.
- ZTG-PY-047 Any other request to a constant `http://` address. Medium severity.

The same computer, private addresses and names without a dot (other containers) are left out.
"""

from __future__ import annotations

import ast

from zero_token_guard.detectors.common.addresses import (
    has_password,
    is_plain_http,
    is_public_host,
)
from zero_token_guard.detectors.common.names import is_sent_secret
from zero_token_guard.detectors.python.context import Context
from zero_token_guard.detectors.python.nodes import is_constant, keyword_value, name_of
from zero_token_guard.detectors.python.rule import python_rule
from zero_token_guard.detectors.python.web import url_argument
from zero_token_guard.findings import Severity

SECRET_RULE = python_rule(
    "ZTG-PY-046",
    "Password sent without encryption",
    "CWE-319",
    "A04",
    "use https://, call starttls() before login() on an email server, and SFTP or SSH in place "
    "of FTP or Telnet",
    "Transport_Layer_Security_Cheat_Sheet",
)
PLAIN_RULE = python_rule(
    "ZTG-PY-047",
    "Request sent without encryption",
    "CWE-319",
    "A04",
    "use the https:// address of the service",
    "Transport_Layer_Security_Cheat_Sheet",
    severity=Severity.MEDIUM,
)
#: Where a request carries data: `requests.post(url, data, json, headers=..., params=...)`.
DATA = frozenset({"data", "json", "params", "headers", "cookies", "content"})
#: How deep a dictionary is followed: `headers = {...}`, `json={"user": {"password": ...}}`.
MAX_DEPTH = 4


def check_call(node: ast.Call, name: str, owner: str, context: Context) -> None:
    sends = _sends_plainly(node, name, owner, context)
    if sends is not None and not context.in_non_production_file():
        context.report(SECRET_RULE if sends else PLAIN_RULE, node)


def _sends_plainly(node: ast.Call, name: str, owner: str, context: Context) -> bool | None:
    """True if the call sends a secret without encryption, False if it sends something else."""
    url = url_argument(node, name, owner, context)
    if url is not None:
        address = context.text_start(url)
        if not is_plain_http(address):
            return None
        return has_password(address) or _carries_secret(node, url, context)
    if name == "Telnet" and "telnetlib" in context.modules:
        return _is_public(node, context) or None
    if name == "FTP" and "ftplib" in context.modules:
        password = node.args[2] if len(node.args) > 2 else keyword_value(node, "passwd")
        return (password is not None and _is_public(node, context)) or None
    if name == "login" and isinstance(node.func, ast.Attribute):
        return _logs_in_plainly(node, context) or None
    return None


def _logs_in_plainly(node: ast.Call, context: Context) -> bool:
    """`server.login(user, password)`, where `server` is `smtplib.SMTP(...)` or `FTP(...)`."""
    password = node.args[1] if len(node.args) > 1 else None
    for keyword in ("password", "passwd"):
        password = password or keyword_value(node, keyword)
    if password is None or is_constant(password, "") or not context.modules & {"smtplib", "ftplib"}:
        return False
    for server in _values(node.func.value, context):
        if not isinstance(server, ast.Call) or not _is_public(server, context):
            continue
        kind = name_of(server.func)
        if kind == "FTP":
            user = node.args[0] if node.args else keyword_value(node, "user")
            return not (isinstance(user, ast.Constant) and user.value == "anonymous")
        if kind == "SMTP" and "starttls" not in context.called_names():
            return True
    return False


def _values(node: ast.AST, context: Context) -> list[ast.expr]:
    """What is kept in `server` or in `self.server`."""
    if isinstance(node, ast.Name):
        return context.values_of(node.id)
    if not isinstance(node, ast.Attribute):
        return []
    return [
        child.value
        for child in context.nodes
        if isinstance(child, ast.Assign)
        and any(isinstance(t, ast.Attribute) and t.attr == node.attr for t in child.targets)
    ]


def _is_public(server: ast.Call, context: Context) -> bool:
    """False when the code says that the server is in the same computer or network."""
    host = server.args[0] if server.args else keyword_value(server, "host")
    if host is None:
        return name_of(server.func) != "SMTP"  # `SMTP()` and then `connect(...)`: not known
    if isinstance(host, ast.Constant) or context.is_static(host):
        return is_public_host(context.text_start(host))
    return True


def _carries_secret(node: ast.Call, url: ast.expr, context: Context) -> bool:
    auth = keyword_value(node, "auth")
    if auth is not None and not is_constant(auth, None):
        return True
    data = [k.value for k in node.keywords if k.arg in DATA] + [
        a for a in node.args if a is not url
    ]
    return any(_has_secret(value, context) for value in data) or _has_secret(url, context)


def _has_secret(node: ast.AST | None, context: Context, depth: int = 0) -> bool:
    """`{"password": password}`, `{"Authorization": f"Bearer {token}"}`, `f"?key={api_key}"`."""
    if node is None or depth > MAX_DEPTH:
        return False
    if isinstance(node, ast.Dict):
        for key, value in zip(node.keys, node.values, strict=True):
            if isinstance(key, ast.Constant) and is_sent_secret(str(key.value)):
                return True
            if _has_secret(value, context, depth + 1):
                return True
        return False
    if isinstance(node, ast.Name):
        return is_sent_secret(node.id) or any(
            _has_secret(value, context, depth + 1) for value in context.values_of(node.id)
        )
    if isinstance(node, ast.Attribute):
        return is_sent_secret(node.attr)
    if isinstance(node, ast.Call) and name_of(node.func) not in {
        "dumps",
        "encode",
        "urlencode",
        "dict",
    }:
        return False
    if isinstance(node, ast.Call) and any(is_sent_secret(k.arg or "") for k in node.keywords):
        return True
    return any(_has_secret(child, context, depth + 1) for child in ast.iter_child_nodes(node))
