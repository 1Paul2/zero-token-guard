"""Rules for small options that leave a program open or waiting (#214). Medium severity.

- ZTG-PY-051 The development server of Flask or Django open to the whole network:
  `app.run(host="0.0.0.0")`. It is not made to receive people from outside. The servers for
  production, such as uvicorn and gunicorn, are left out.
- ZTG-PY-052 `requests.get(url)` without `timeout`: one slow server leaves the program waiting
  forever. `httpx` already has a limit.
- ZTG-PY-053 Text from the request put inside the message of a log: a line break in it adds false
  lines. `logging.info("failed for %r", name)` is accepted.
"""

from __future__ import annotations

import ast

from zero_token_guard.detectors.python.context import Context
from zero_token_guard.detectors.python.leaks import LOG_METHODS, is_logger
from zero_token_guard.detectors.python.nodes import keyword_value
from zero_token_guard.detectors.python.rule import python_rule
from zero_token_guard.detectors.python.web import HTTP_CLIENT_METHODS, OTHER_RUNNERS
from zero_token_guard.findings import Severity

OPEN_SERVER_RULE = python_rule(
    "ZTG-PY-051",
    "Development server open to the network",
    "CWE-1327",
    "A02",
    'use host="127.0.0.1" to develop, and a server such as gunicorn to publish the site',
    "Attack_Surface_Analysis_Cheat_Sheet",
    severity=Severity.MEDIUM,
)
TIMEOUT_RULE = python_rule(
    "ZTG-PY-052",
    "Request without a time limit",
    "CWE-400",
    "A10",
    "add timeout=10, so a slow server cannot leave the program waiting forever",
    "Denial_of_Service_Cheat_Sheet",
    severity=Severity.MEDIUM,
)
LOG_TEXT_RULE = python_rule(
    "ZTG-PY-053",
    "Text of the request written to a log as it is",
    "CWE-117",
    "A09",
    'write it with %r, which shows the line breaks: logger.info("failed for %r", name)',
    "Logging_Cheat_Sheet",
    severity=Severity.MEDIUM,
)
EVERY_ADDRESS = ("0.0.0.0", "::", "[::]")


def check_call(node: ast.Call, name: str, owner: str, context: Context) -> None:
    rule = None
    if name in {"run", "call_command"}:
        if _opens_server(node, name, owner, context):
            rule = OPEN_SERVER_RULE
    elif owner == "requests" and name in HTTP_CLIENT_METHODS:
        # `**options` may hold the limit
        if not any(keyword.arg in {"timeout", None} for keyword in node.keywords):
            rule = TIMEOUT_RULE
    elif name in LOG_METHODS and isinstance(node.func, ast.Attribute) and node.args:
        message = node.args[0]
        if is_logger(node.func.value) and not isinstance(message, ast.Constant):
            if context.builds_string(message) and context.from_request(message):
                rule = LOG_TEXT_RULE
    if rule is not None and not context.in_non_production_file():
        context.report(rule, node)


def _opens_server(node: ast.Call, name: str, owner: str, context: Context) -> bool:
    """`app.run(host="0.0.0.0")` and `call_command("runserver", "0.0.0.0:8000")`."""
    texts = [arg.value for arg in node.args if isinstance(arg, ast.Constant)]
    if name == "call_command":
        return texts[:1] == ["runserver"] and str(texts[-1]).startswith(EVERY_ADDRESS)
    if "flask" not in context.modules or not owner or owner in OTHER_RUNNERS:
        return False
    host = node.args[0] if node.args else keyword_value(node, "host")
    return isinstance(host, ast.Constant) and host.value in EVERY_ADDRESS
