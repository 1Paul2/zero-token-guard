"""Rules for information that ends up where it can be read: logs and answers.

- ZTG-PY-007 A password, token or key passed to a logging call (`logger.info(...)`), or all the
  headers or cookies of the request, which have the session of the user.
- ZTG-PY-008 A traceback sent to the client: `traceback.format_exc()` inside a web response
  (`jsonify`, `Response`, `HTTPException`...) or returned with an error status (`..., 500`).
"""

from __future__ import annotations

import ast

from zero_token_guard.detectors.common.names import is_secret_name
from zero_token_guard.detectors.python.context import Context
from zero_token_guard.detectors.python.nodes import name_of, owner_of
from zero_token_guard.detectors.python.rule import python_rule

LOG_SECRET_RULE = python_rule(
    "ZTG-PY-007",
    "Secret written to a log",
    "CWE-532",
    "A09",
    "log that the value was used, never the value itself; mask it if it must be identified",
    "Logging_Cheat_Sheet",
)
TRACEBACK_RULE = python_rule(
    "ZTG-PY-008",
    "Error details sent to the client",
    "CWE-209",
    "A10",
    "log the traceback on the server and answer with a generic message and an error ID",
    "Error_Handling_Cheat_Sheet",
)

#: Logging methods, called on something named like a logger (`logger`, `log`, `self.logger`).
LOG_METHODS = frozenset(
    {"debug", "info", "warning", "warn", "error", "critical", "exception", "fatal", "log"}
)
#: Calls whose result still shows the value they get (anything else, such as `len` or `mask`,
#: is taken to hide it).
SHOWING_CALLS = frozenset({"str", "repr", "format", "dumps", "dict"})
#: Parts of the request with the session cookie or the `Authorization` header of the user.
SESSION_PARTS = frozenset({"headers", "cookies", "COOKIES", "META"})
#: Functions that build a web response (Flask, Django, FastAPI, Starlette).
RESPONSE_CALLS = frozenset(
    {
        "jsonify", "make_response", "Response", "HttpResponse", "JsonResponse",
        "HttpResponseServerError", "JSONResponse", "HTMLResponse", "PlainTextResponse",
        "HTTPException", "abort",
    }
)  # fmt: skip
TRACEBACK_FUNCTIONS = frozenset({"format_exc", "format_exception", "format_tb", "format_stack"})


def check_call(node: ast.Call, name: str, owner: str, context: Context) -> None:
    if name in LOG_METHODS and isinstance(node.func, ast.Attribute):
        # the headers of a request are fine in the log of a test or an example
        sessions = not context.in_non_production_file()
        if is_logger(node.func.value) and any(
            _shown_secret(arg, sessions) for arg in [*node.args, *(k.value for k in node.keywords)]
        ):
            context.report(LOG_SECRET_RULE, node)

    if name in RESPONSE_CALLS and _has_traceback(node):
        context.report(TRACEBACK_RULE, node)


def check_return(node: ast.Return, context: Context) -> None:
    if node.value is not None and _error_status(node.value) and _has_traceback(node.value):
        context.report(TRACEBACK_RULE, node)


# Correccion - Poll: las cabeceras y las cookies completas tienen la sesion del usuario (#214)
def _shown_secret(node: ast.AST, sessions: bool) -> bool:
    """True if `node`, written to a log, shows a variable, attribute or key named like a
    secret. Values passed through other functions (`len(token)`, `mask(token)`) or compared
    (`token is None`) are not shown."""
    if isinstance(node, ast.Name):
        return is_secret_name(node.id)
    if isinstance(node, ast.Attribute):
        if sessions and node.attr in SESSION_PARTS and name_of(node.value) == "request":
            return True
        return is_secret_name(node.attr)
    if isinstance(node, ast.Subscript):
        key = node.slice
        return (
            isinstance(key, ast.Constant)
            and isinstance(key.value, str)
            and is_secret_name(key.value)
        )
    if isinstance(node, ast.Call):
        if name_of(node.func) not in SHOWING_CALLS:
            return False
        return any(
            _shown_secret(arg, sessions) for arg in [*node.args, *(k.value for k in node.keywords)]
        )
    if isinstance(node, ast.Compare | ast.BoolOp | ast.UnaryOp | ast.Lambda):
        return False
    return any(_shown_secret(child, sessions) for child in ast.iter_child_nodes(node))


def is_logger(node: ast.AST) -> bool:
    """`logging`, `logger`, `log`, `self.logger`, `app.logger`, `LOG`, `_log`."""
    name = name_of(node).casefold().strip("_")
    return name in {"log", "logger", "logging"} or name.endswith(("_log", "logger"))


def _mentions_debug(node: ast.AST) -> bool:
    return any("debug" in name_of(child).casefold() for child in ast.walk(node))


def _has_traceback(node: ast.AST) -> bool:
    """A `traceback.format_exc()`-like call in `node`, except one shown only in debug mode:
    `traceback.format_exc() if settings.DEBUG else "Internal Server Error"`."""
    if isinstance(node, ast.IfExp) and _mentions_debug(node.test):
        return _has_traceback(node.orelse)
    if (
        isinstance(node, ast.Call)
        and name_of(node.func) in TRACEBACK_FUNCTIONS
        and owner_of(node.func) == "traceback"
    ):
        return True
    return any(_has_traceback(child) for child in ast.iter_child_nodes(node))


def _error_status(node: ast.AST) -> bool:
    """`(body, 500)`: a returned tuple with an HTTP error status."""
    return isinstance(node, ast.Tuple) and any(
        isinstance(item, ast.Constant) and type(item.value) is int and 400 <= item.value <= 599
        for item in node.elts
    )
