"""Python vulnerability rules (issue #18), built on the standard `ast` module.

Working on the syntax tree instead of text means comments, strings that merely mention
`eval`, and parameterized queries are never confused with the real thing. Files that do not
parse are skipped silently.

Rules:
- ZTG-PY-001 SQL built with an f-string, `+`, `%` or `.format()` and passed to `execute`
  (also through a variable assigned in the same function).
- ZTG-PY-002 `eval` / `exec` on anything but a constant.
- ZTG-PY-003 `shell=True` (or `os.system` / `os.popen`) with a command that is not constant.
- ZTG-PY-004 TLS certificate checks turned off (`verify=False`, unverified SSL contexts).
- ZTG-PY-005 `pickle` / `marshal` / `dill` loads, and `yaml.load` without a safe loader.
- ZTG-PY-006 `DEBUG = True` hardcoded in a settings file that is not a dev/test one.
- ZTG-PY-007 A password, token or key passed to a logging call (`logger.info(...)`).
- ZTG-PY-008 A traceback sent to the client: `traceback.format_exc()` inside a web response
  (`jsonify`, `Response`, `HTTPException`...) or returned with an error status (`..., 500`).
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

from zero_token_guard.detectors.base import PYTHON_EXTENSIONS, Detector, SourceFile
from zero_token_guard.findings import Finding, Severity
from zero_token_guard.rules import Rule, register

DETECTOR_NAME = "python"


def _register(rule_id, title, cwe, owasp, fix_hint, cheat_sheet, severity=Severity.HIGH) -> Rule:
    return register(
        Rule(rule_id, title, severity, cwe, owasp, fix_hint, cheat_sheet, DETECTOR_NAME)
    )


SQL_RULE = _register(
    "ZTG-PY-001",
    "SQL injection",
    "CWE-89",
    "A05",
    "use a parameterized query: execute(sql, params) with placeholders, never string building",
    "SQL_Injection_Prevention_Cheat_Sheet",
)
EVAL_RULE = _register(
    "ZTG-PY-002",
    "Code injection with eval/exec",
    "CWE-95",
    "A05",
    "parse the data instead (json.loads, ast.literal_eval) or map the input to allowed actions",
    "Injection_Prevention_Cheat_Sheet",
)
SHELL_RULE = _register(
    "ZTG-PY-003",
    "OS command injection",
    "CWE-78",
    "A05",
    "pass the command as a list without shell=True, e.g. subprocess.run(['ls', path])",
    "OS_Command_Injection_Defense_Cheat_Sheet",
)
TLS_RULE = _register(
    "ZTG-PY-004",
    "TLS certificate verification disabled",
    "CWE-295",
    "A07",
    "keep certificate verification on; pass verify='path/to/ca.pem' for a private CA",
    "Transport_Layer_Security_Cheat_Sheet",
)
DESERIALIZATION_RULE = _register(
    "ZTG-PY-005",
    "Unsafe deserialization",
    "CWE-502",
    "A08",
    "use json or yaml.safe_load for data you did not create; never unpickle untrusted data",
    "Deserialization_Cheat_Sheet",
)
DEBUG_RULE = _register(
    "ZTG-PY-006",
    "Debug mode hardcoded on",
    "CWE-489",
    "A02",
    "read DEBUG from an environment variable and keep it False in production",
    "Django_Security_Cheat_Sheet",
)
LOG_SECRET_RULE = _register(
    "ZTG-PY-007",
    "Secret written to a log",
    "CWE-532",
    "A09",
    "log that the value was used, never the value itself; mask it if it must be identified",
    "Logging_Cheat_Sheet",
)
TRACEBACK_RULE = _register(
    "ZTG-PY-008",
    "Error details sent to the client",
    "CWE-209",
    "A10",
    "log the traceback on the server and answer with a generic message and an error ID",
    "Error_Handling_Cheat_Sheet",
)

SQL_METHODS = frozenset(
    {"execute", "executemany", "executescript", "mogrify", "raw", "read_sql", "read_sql_query"}
)
SQL_WRAPPERS = frozenset({"text", "sql", "SQL"})
SUBPROCESS_FUNCTIONS = frozenset({"run", "call", "check_call", "check_output", "Popen"})
SHELL_FUNCTIONS = frozenset({"system", "popen"})
HTTP_FUNCTIONS = frozenset(
    {
        "get", "post", "put", "patch", "delete", "head", "options", "request", "send",
        "Client", "AsyncClient", "Session", "stream", "urlopen",
    }
)  # fmt: skip
UNSAFE_LOADERS = frozenset({"Loader", "UnsafeLoader", "FullLoader"})
PICKLE_MODULES = frozenset({"pickle", "cPickle", "_pickle", "dill", "marshal", "cloudpickle"})

#: Logging methods, called on something named like a logger (`logger`, `log`, `self.logger`).
LOG_METHODS = frozenset(
    {"debug", "info", "warning", "warn", "error", "critical", "exception", "fatal", "log"}
)
#: The last word of a name that holds a secret: `password`, `user.password`, `access_token`.
SECRET_WORDS = frozenset(
    {"password", "passwd", "pwd", "passphrase", "secret", "token", "apikey", "credential",
     "credentials"}
)  # fmt: skip
#: Two-word endings that hold a secret: `api_key`, `SECRET_KEY`, `privateKey`.
SECRET_PAIRS = frozenset({("api", "key"), ("secret", "key"), ("private", "key"), ("access", "key")})
#: Calls whose result still shows the value they get (anything else, such as `len` or `mask`,
#: is taken to hide it).
SHOWING_CALLS = frozenset({"str", "repr", "format", "dumps", "dict"})
#: Functions that build a web response (Flask, Django, FastAPI, Starlette).
RESPONSE_CALLS = frozenset(
    {
        "jsonify", "make_response", "Response", "HttpResponse", "JsonResponse",
        "HttpResponseServerError", "JSONResponse", "HTMLResponse", "PlainTextResponse",
        "HTTPException", "abort",
    }
)  # fmt: skip
TRACEBACK_FUNCTIONS = frozenset({"format_exc", "format_exception", "format_tb", "format_stack"})

#: Settings files where DEBUG = True is fine.
DEV_SETTINGS_WORDS = ("dev", "local", "test", "debug", "example", "sample")

#: How deep `name = <expr>` assignments are followed when looking for string building.
MAX_DEPTH = 3


def _name(node: ast.AST) -> str:
    """`subprocess.run` -> "run", `eval` -> "eval", anything else -> ""."""
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Name):
        return node.id
    return ""


def _owner(node: ast.AST) -> str:
    """`subprocess.run` -> "subprocess", `a.b.run` -> "b", `run` -> ""."""
    if isinstance(node, ast.Attribute):
        return _name(node.value)
    return ""


WORD = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+")


def is_secret_name(name: str) -> bool:
    """`password`, `user_password`, `accessToken`, `SECRET_KEY`: yes. `password_hash`,
    `token_count`, `tokenizer`: no (the last word decides)."""
    words = [w.casefold() for w in WORD.findall(name)]
    if not words:
        return False
    return words[-1] in SECRET_WORDS or tuple(words[-2:]) in SECRET_PAIRS


def _shown_secret(node: ast.AST) -> bool:
    """True if `node`, written to a log, shows a variable, attribute or key named like a
    secret. Values passed through other functions (`len(token)`, `mask(token)`) or compared
    (`token is None`) are not shown."""
    if isinstance(node, ast.Name):
        return is_secret_name(node.id)
    if isinstance(node, ast.Attribute):
        return is_secret_name(node.attr)
    if isinstance(node, ast.Subscript):
        key = node.slice
        return (
            isinstance(key, ast.Constant)
            and isinstance(key.value, str)
            and is_secret_name(key.value)
        )
    if isinstance(node, ast.Call):
        if _name(node.func) not in SHOWING_CALLS:
            return False
        return any(_shown_secret(arg) for arg in [*node.args, *(k.value for k in node.keywords)])
    if isinstance(node, ast.Compare | ast.BoolOp | ast.UnaryOp | ast.Lambda):
        return False
    return any(_shown_secret(child) for child in ast.iter_child_nodes(node))


def _is_logger(node: ast.AST) -> bool:
    """`logging`, `logger`, `log`, `self.logger`, `app.logger`, `LOG`, `_log`."""
    name = _name(node).casefold().strip("_")
    return name in {"log", "logger", "logging"} or name.endswith(("_log", "logger"))


def _mentions_debug(node: ast.AST) -> bool:
    return any("debug" in _name(child).casefold() for child in ast.walk(node))


def _has_traceback(node: ast.AST) -> bool:
    """A `traceback.format_exc()`-like call in `node`, except one shown only in debug mode:
    `traceback.format_exc() if settings.DEBUG else "Internal Server Error"`."""
    if isinstance(node, ast.IfExp) and _mentions_debug(node.test):
        return _has_traceback(node.orelse)
    if (
        isinstance(node, ast.Call)
        and _name(node.func) in TRACEBACK_FUNCTIONS
        and _owner(node.func) == "traceback"
    ):
        return True
    return any(_has_traceback(child) for child in ast.iter_child_nodes(node))


def _error_status(node: ast.AST) -> bool:
    """`(body, 500)`: a returned tuple with an HTTP error status."""
    return isinstance(node, ast.Tuple) and any(
        isinstance(item, ast.Constant) and type(item.value) is int and 400 <= item.value <= 599
        for item in node.elts
    )


def _keyword(call: ast.Call, name: str) -> ast.expr | None:
    for keyword in call.keywords:
        if keyword.arg == name:
            return keyword.value
    return None


def _is_constant(node: ast.AST | None, value: object = ...) -> bool:
    if not isinstance(node, ast.Constant):
        return False
    return value is ... or node.value is value


def _is_constant_command(node: ast.AST) -> bool:
    """A command that cannot contain input: a constant string or a list of them."""
    if isinstance(node, ast.Constant):
        return True
    if isinstance(node, ast.List | ast.Tuple):
        return all(isinstance(item, ast.Constant) for item in node.elts)
    return False


class _Scope:
    """Every value assigned to each name in one function (or the module), in any branch."""

    def __init__(self) -> None:
        self.assigned: dict[str, list[ast.expr]] = {}

    def add(self, name: str, value: ast.expr) -> None:
        self.assigned.setdefault(name, []).append(value)


class _Visitor(ast.NodeVisitor):
    def __init__(self, path: Path) -> None:
        self.path = path
        self.findings: list[Finding] = []
        self.scopes = [_Scope()]

    # --- scopes ---

    def _visit_function(self, node: ast.AST) -> None:
        self.scopes.append(_Scope())
        self.generic_visit(node)
        self.scopes.pop()

    visit_FunctionDef = _visit_function
    visit_AsyncFunctionDef = _visit_function
    visit_Lambda = _visit_function

    def visit_Assign(self, node: ast.Assign) -> None:
        self.generic_visit(node)
        for target in node.targets:
            if isinstance(target, ast.Name):
                self.scopes[-1].add(target.id, node.value)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        self.generic_visit(node)
        if isinstance(node.target, ast.Name) and node.value is not None:
            self.scopes[-1].add(node.target.id, node.value)

    def visit_AugAssign(self, node: ast.AugAssign) -> None:
        # `query += f"... {x}"` makes `query` dynamic.
        self.generic_visit(node)
        if isinstance(node.target, ast.Name) and isinstance(node.op, ast.Add):
            added = ast.BinOp(left=ast.Constant(""), op=ast.Add(), right=node.value)
            self.scopes[-1].add(node.target.id, added)

    # --- string building ---

    def _is_static(self, node: ast.AST, depth: int = 0) -> bool:
        """True if `node` is made only of constants, so it cannot carry input."""
        if depth > MAX_DEPTH:
            return False
        if isinstance(node, ast.Constant):
            return True
        if isinstance(node, ast.JoinedStr):
            return all(
                self._is_static(part.value, depth + 1)
                for part in node.values
                if isinstance(part, ast.FormattedValue)
            )
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add | ast.Mod):
            return self._is_static(node.left, depth + 1) and self._is_static(node.right, depth + 1)
        if isinstance(node, ast.Tuple | ast.List):
            return all(self._is_static(item, depth + 1) for item in node.elts)
        if isinstance(node, ast.IfExp):  # "AND active = 1" if only_active else ""
            return self._is_static(node.body, depth + 1) and self._is_static(node.orelse, depth + 1)
        if isinstance(node, ast.Name):
            values = self.scopes[-1].assigned.get(node.id)
            return bool(values) and all(self._is_static(v, depth + 1) for v in values)
        return False

    def _builds_string(self, node: ast.AST, depth: int = 0) -> bool:
        """True if `node` builds a string with values that may come from input."""
        if depth > MAX_DEPTH or self._is_static(node):
            return False
        if isinstance(node, ast.JoinedStr):
            return any(isinstance(part, ast.FormattedValue) for part in node.values)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            return any(
                _is_constant(p) and isinstance(p.value, str) or self._builds_string(p, depth + 1)
                for p in (node.left, node.right)
            )
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
            return isinstance(node.left, ast.Constant) and isinstance(node.left.value, str)
        if isinstance(node, ast.Call) and _name(node.func) == "format":
            receiver = node.func.value if isinstance(node.func, ast.Attribute) else None
            return isinstance(receiver, ast.Constant) and bool(node.args or node.keywords)
        if isinstance(node, ast.Name):
            values = self.scopes[-1].assigned.get(node.id, [])
            return any(self._builds_string(value, depth + 1) for value in values)
        return False

    # --- rules ---

    def visit_Call(self, node: ast.Call) -> None:
        self.generic_visit(node)
        name, owner = _name(node.func), _owner(node.func)
        first = node.args[0] if node.args else None

        if name in SQL_METHODS and isinstance(node.func, ast.Attribute) and first is not None:
            query = first
            if isinstance(query, ast.Call) and _name(query.func) in SQL_WRAPPERS and query.args:
                query = query.args[0]
            if self._builds_string(query):
                self._report(SQL_RULE, node)

        elif name in {"eval", "exec"} and isinstance(node.func, ast.Name) and first is not None:
            if not _is_constant(first):
                self._report(EVAL_RULE, node)

        elif name in SUBPROCESS_FUNCTIONS and owner in {"subprocess", ""}:
            command = first if first is not None else _keyword(node, "args")
            shell = _keyword(node, "shell")
            if shell is not None and not _is_constant(shell, False) and command is not None:
                if not _is_constant_command(command):
                    self._report(SHELL_RULE, node)

        elif name in SHELL_FUNCTIONS and owner == "os" and first is not None:
            if not _is_constant_command(first):
                self._report(SHELL_RULE, node)

        if _is_constant(_keyword(node, "verify"), False) and name in HTTP_FUNCTIONS:
            self._report(TLS_RULE, node)
        elif name == "_create_unverified_context" and owner == "ssl":
            self._report(TLS_RULE, node)

        if name in LOG_METHODS and isinstance(node.func, ast.Attribute):
            if _is_logger(node.func.value) and any(
                _shown_secret(arg) for arg in [*node.args, *(k.value for k in node.keywords)]
            ):
                self._report(LOG_SECRET_RULE, node)

        if name in RESPONSE_CALLS and _has_traceback(node):
            self._report(TRACEBACK_RULE, node)

        if name in {"loads", "load", "Unpickler"} and owner in PICKLE_MODULES:
            self._report(DESERIALIZATION_RULE, node)
        elif name in {"unsafe_load", "unsafe_load_all"} and owner == "yaml":
            self._report(DESERIALIZATION_RULE, node)
        elif name in {"load", "load_all"} and owner == "yaml":
            # A custom loader cannot be judged, so only a missing or a known unsafe one counts.
            loader = _keyword(node, "Loader") or (node.args[1] if len(node.args) > 1 else None)
            if loader is None or _name(loader) in UNSAFE_LOADERS:
                self._report(DESERIALIZATION_RULE, node)

    def visit_Return(self, node: ast.Return) -> None:
        self.generic_visit(node)
        if node.value is not None and _error_status(node.value) and _has_traceback(node.value):
            self._report(TRACEBACK_RULE, node)

    def visit_Module(self, node: ast.Module) -> None:
        self.generic_visit(node)
        if not _is_production_settings(self.path):
            return
        for statement in node.body:
            if isinstance(statement, ast.Assign) and _is_constant(statement.value, True):
                if any(isinstance(t, ast.Name) and t.id == "DEBUG" for t in statement.targets):
                    self._report(DEBUG_RULE, statement)

    def _report(self, rule: Rule, node: ast.AST) -> None:
        line = getattr(node, "lineno", 1)
        # `return jsonify(traceback.format_exc()), 500` matches twice: report it once.
        if not any(f.rule_id == rule.rule_id and f.line == line for f in self.findings):
            self.findings.append(rule.finding(self.path, line))


def _is_production_settings(path: Path) -> bool:
    """`settings.py`, `prod.py`, `config/production.py`... but not dev or test settings."""
    parts = [part.casefold() for part in path.parts[-3:]]
    name = path.stem.casefold()
    looks_like_settings = any(
        word in name for word in ("settings", "config", "prod", "production", "base")
    ) or any(part in {"settings", "config"} for part in parts[:-1])
    if not looks_like_settings:
        return False
    return not any(word in part for part in parts for word in DEV_SETTINGS_WORDS)


class PythonRulesDetector(Detector):
    name = DETECTOR_NAME
    extensions = PYTHON_EXTENSIONS

    def scan(self, source: SourceFile) -> list[Finding]:
        tree = source.python_ast
        if tree is None:
            return []  # not Python, or a syntax error: skipped silently
        visitor = _Visitor(source.path)
        try:
            visitor.visit(tree)
        except RecursionError:
            return []
        return sorted(visitor.findings, key=lambda f: (f.line, f.rule_id))
