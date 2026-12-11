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
- ZTG-PY-006 `DEBUG = True` hardcoded in a settings file that is not a dev/test one, or a
  Flask app started with `app.run(debug=True)`, which turns on the interactive debugger.
- ZTG-PY-007 A password, token or key passed to a logging call (`logger.info(...)`).
- ZTG-PY-008 A traceback sent to the client: `traceback.format_exc()` inside a web response
  (`jsonify`, `Response`, `HTTPException`...) or returned with an error status (`..., 500`).
- ZTG-PY-009 A file opened, sent, saved or deleted at a path taken from the request
  (`open(request.args["f"])`, `send_file(name)` for a route parameter, an upload saved under
  the client's file name).
- ZTG-PY-010 A URL taken from the request fetched by the server (`requests.get(url)`,
  `httpx`, `urlopen`), unless the scheme and host are written in the code.
- ZTG-PY-011 CSRF protection turned off: Django's `@csrf_exempt`, Flask-WTF's
  `WTF_CSRF_ENABLED = False`. Test and development settings are not reported.
- ZTG-PY-012 A webhook handler that trusts the provider's event without checking its
  signature (CWE-345, #208), at high severity for a known payment provider (Stripe,
  PayPal). ZTG-PY-013 is the same at medium severity for other webhook handlers.
  `constructEvent`, `hmac.new` with a constant-time comparison (`compare_digest`),
  the `svix` library, or any function with `signature` or `verify` in its name counts
  as checked.

Input from the request is followed through variables of the same function, f-strings,
`os.path.join` and `/`; any other call (`secure_filename`, `basename`) counts as a check.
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
PATH_RULE = _register(
    "ZTG-PY-009",
    "Path traversal",
    "CWE-22",
    "A01",
    "keep only the file name (secure_filename, os.path.basename) and serve it from a fixed "
    "folder, e.g. send_from_directory(folder, name)",
    "Input_Validation_Cheat_Sheet",
)
SSRF_RULE = _register(
    "ZTG-PY-010",
    "Server-side request forgery",
    "CWE-918",
    "A01",
    "never fetch a URL taken from the request; keep a fixed base URL or check the host "
    "against a list of allowed hosts",
    "Server_Side_Request_Forgery_Prevention_Cheat_Sheet",
)
CSRF_RULE = _register(
    "ZTG-PY-011",
    "CSRF protection turned off",
    "CWE-352",
    "A01",
    "keep CSRF protection on; an API that does not use cookies can send its token in a header",
    "Cross-Site_Request_Forgery_Prevention_Cheat_Sheet",
)
WEBHOOK_RULE = _register(
    "ZTG-PY-012",
    "Webhook accepted without checking the provider signature",
    "CWE-345",
    "A08",
    "verify the signature before trusting the event: stripe.Webhook.construct_event, "
    "hmac.compare_digest, or your provider's verify helper",
    "Input_Validation_Cheat_Sheet",
)
#: The same rule at medium severity, for webhook handlers that are not a known
#: payment provider's (see the JS twin, ZTG-JS-011).
WEBHOOK_RULE_MEDIUM = _register(
    "ZTG-PY-013",
    "Webhook accepted without checking the provider signature",
    "CWE-345",
    "A08",
    "verify the signature before trusting the event (HMAC comparison, "
    "constant-time, against the provider's secret)",
    "Input_Validation_Cheat_Sheet",
    severity=Severity.MEDIUM,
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

#: Parts of the web request that the client controls (Flask, Django, FastAPI, Starlette...).
REQUEST_INPUTS = frozenset(
    {
        "args", "form", "values", "files", "json", "data", "get_json", "get_data", "cookies",
        "GET", "POST", "FILES", "COOKIES", "body", "query_params", "path_params",
        "match_info", "query",
    }
)  # fmt: skip
#: Calls that keep what they get in their result: a path or URL built from input is still
#: input. Any other call (`secure_filename`, `basename`, `int`, a lookup) is taken to check it.
KEEPING_CALLS = frozenset(
    {
        "join", "Path", "PurePath", "PosixPath", "WindowsPath", "joinpath", "str", "format",
        "abspath", "normpath", "realpath", "resolve", "expanduser", "get", "getlist",
        "get_json", "strip", "lower", "urljoin", "with_name", "with_suffix",
    }
)  # fmt: skip
#: Route parameters are input too: `@app.route("/files/<path:name>")`, `@app.get("/f/{name}")`.
ROUTE_PARAMETER = re.compile(r"<(?:\w+:)?(\w+)>|\{(\w+)(?::[^}]*)?\}")
#: Functions that read, write or delete the file at the path they get (first argument).
FILE_FUNCTIONS = {
    "": frozenset({"open", "send_file", "FileResponse"}),
    "io": frozenset({"open"}),
    "flask": frozenset({"send_file"}),
    "os": frozenset({"remove", "unlink", "rmdir", "listdir", "scandir", "rename"}),
    "shutil": frozenset({"rmtree", "copy", "copyfile", "copy2", "move"}),
    "responses": frozenset({"FileResponse"}),
}
#: Methods of a path object (`(folder / name).read_text()`) and of an uploaded file
#: (`upload.save(path)`).
PATH_METHODS = frozenset(
    {"read_text", "read_bytes", "write_text", "write_bytes", "unlink", "rmdir", "open"}
)
#: HTTP clients that fetch the URL they get: `requests.get(url)`, `httpx.post(url)`.
HTTP_CLIENTS = frozenset({"requests", "httpx"})
HTTP_CLIENT_METHODS = frozenset(
    {"get", "post", "put", "patch", "delete", "head", "options", "request", "stream"}
)
#: Settings that turn CSRF protection off when set to False (Flask-WTF).
CSRF_SETTINGS = frozenset({"WTF_CSRF_ENABLED", "WTF_CSRF_CHECK_DEFAULT"})
#: Files and config classes for tests or local development, where CSRF may be off.
NON_PRODUCTION_WORDS = ("test", "dev", "local", "debug", "example", "sample")
#: `run(debug=True)` of these is not Flask's debugger (`asyncio.run(main(), debug=True)`).
OTHER_RUNNERS = frozenset({"asyncio", "uvicorn", "subprocess", "trio", "anyio"})
#: A URL whose scheme and host are written in the code: only the path can change.
FIXED_HOST = re.compile(r"^[a-z][a-z0-9+.\-]*://[^/{}]+/", re.IGNORECASE)

# --- webhooks without a signature check (ZTG-PY-012/013, CWE-345, #208) -----------------------
# A webhook address is public: anyone can POST "the payment was completed". Recognition is
# handler-scoped (redesigned after the #217 review): a *route* handler qualifies by its
# decorator path, by the file's last path segments, or by provider event fields in its own
# body — a non-route function named like `create_stripe_customer` never qualifies. The
# signature check must be in the handler or in a same-file function it calls.

#: Route/path or file-name words that make a handler a webhook handler.
WEBHOOK_WORD = re.compile(r"webhook|stripe|github|paypal|clerk", re.IGNORECASE)
#: Known payment providers: their events move money, so they are high severity.
PAYMENT_PROVIDER = re.compile(r"stripe|paypal", re.IGNORECASE)
#: Provider event shapes: `event["type"]`/`event.type` next to a known payment event,
#: the `X-GitHub-Event` header, svix/stripe signature headers.
WEBHOOK_EVENT = re.compile(
    r"(?:event|payload|data|body)[\"']?\s*(?:\[|\.|\.get\()\s*[\"']?type[\"']?[^;\n]{0,80}"
    r"(?:checkout\.session\.completed|payment_intent|invoice\.|charge\.)"
    r"|x-github-event|svix-id|stripe-signature",
    re.IGNORECASE,
)
PAYMENT_EVENT = re.compile(
    r"(?:event|payload|data|body)[\"']?\s*(?:\[|\.|\.get\()\s*[\"']?type[\"']?[^;\n]{0,80}"
    r"(?:checkout\.session\.completed|payment_intent|invoice\.|charge\.)",
    re.IGNORECASE,
)


def _path_tail(path: Path, segments: int = 3) -> str:
    """The file's last path segments: enough for `webhooks/stripe.py`, never an ancestor
    folder's name from an absolute path."""
    parts = [part for part in path.parts if part not in ("/", "\\")]
    return "/".join(parts[-segments:]) if parts else str(path)


def _route_strings(node: ast.FunctionDef | ast.AsyncFunctionDef) -> list[str]:
    """The string arguments of the function's route decorators (`@app.post("/…")`)."""
    routes: list[str] = []
    for dec in node.decorator_list:
        if not isinstance(dec, ast.Call):
            continue
        for arg in dec.args:
            if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                routes.append(arg.value)
    return routes


def _is_route_handler(node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    """True when a decorator registers a route (route/post/get/…/api_route/websocket).
    A plain helper function is not a handler."""
    routing = {"route", "post", "get", "put", "delete", "patch", "api_route", "websocket"}
    for dec in node.decorator_list:
        target = dec.func if isinstance(dec, ast.Call) else dec
        if _name(target) in routing:
            return True
    return False


def _body_uses_event(node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    """True when the handler body reads a *provider event*, not just any request:
    a webhook signature/event header name, or the event's `type` read from the payload
    (with a provider event name compared nearby). Generic request access
    (`request.args`, `.json()` on a response) is not an event (#217 review regression:
    the SSRF safe example's `request.args` + `.json()` must not qualify)."""
    has_payload = False
    has_type_read = False
    for child in ast.walk(node):
        if isinstance(child, ast.Constant) and isinstance(child.value, str):
            low = child.value.casefold()
            if any(
                h in low
                for h in ("x-github-event", "stripe-signature", "svix-id", "x-hub-signature")
            ):
                return True
            if PAYMENT_EVENT.search(child.value):
                return True
        if isinstance(child, ast.Attribute) and child.attr in {"get_json", "data"}:
            has_payload = True
        if isinstance(child, ast.Subscript) and isinstance(child.slice, ast.Constant):
            if child.slice.value == "type":
                has_type_read = True
        if isinstance(child, ast.Call) and _name(child.func) == "get":
            for arg in child.args:
                if isinstance(arg, ast.Constant) and arg.value == "type":
                    has_type_read = True
    return has_payload and has_type_read


def _checks_signature_in_scope(nodes: list[ast.AST]) -> bool:
    """A signature check in these nodes: a verifier call (`construct_event`, any
    `*verify*`/`*signature*` call), or `compare_digest` (a constant-time comparison —
    `hmac.new` alone may serve another purpose)."""
    for root in nodes:
        for node in ast.walk(root):
            if isinstance(node, ast.Call):
                called = _name(node.func).casefold()
                if "signature" in called or "verify" in called or called == "compare_digest":
                    return True
            if isinstance(node, ast.Attribute) and node.attr in {
                "construct_event",
                "compare_digest",
            }:
                return True
            if isinstance(node, ast.Name) and node.id == "compare_digest":
                return True
    return False


def _webhook_findings(
    tree: ast.Module, path: Path
) -> list[tuple[Rule, ast.FunctionDef | ast.AsyncFunctionDef]]:
    """(rule, handler) per unverified webhook route handler (redesigned, #217 review):
    handler-scoped recognition and handler-scoped signature checks."""
    tail = _path_tail(path)
    functions: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            functions.setdefault(node.name, node)
    svix_imported = any(
        (isinstance(n, ast.ImportFrom) and (n.module or "").split(".")[0] == "svix")
        or (isinstance(n, ast.Import) and any(a.name.split(".")[0] == "svix" for a in n.names))
        for n in ast.walk(tree)
    )
    out: list[tuple[Rule, ast.FunctionDef | ast.AsyncFunctionDef]] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            continue
        if not _is_route_handler(node):
            continue
        routes = " ".join(_route_strings(node))
        payment = bool(PAYMENT_PROVIDER.search(routes) or PAYMENT_PROVIDER.search(tail))
        event = _body_uses_event(node)
        if not (WEBHOOK_WORD.search(routes) or WEBHOOK_WORD.search(tail) or event):
            continue
        if svix_imported or _checks_signature_in_scope([node]):
            continue
        called: set[str] = set()
        for child in ast.walk(node):
            if isinstance(child, ast.Call):
                called_name = _name(child.func)
                if called_name:
                    called.add(called_name)
        callees = [functions[name] for name in called if name in functions]
        if callees and _checks_signature_in_scope(callees):
            continue
        rule = WEBHOOK_RULE if payment else WEBHOOK_RULE_MEDIUM
        if PAYMENT_EVENT.search(ast.dump(node)):
            rule = WEBHOOK_RULE
        out.append((rule, node))
    return out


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


def _chain(node: ast.AST) -> list[str]:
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


def _reads_request(node: ast.AST) -> bool:
    """`request.args["f"]`, `request.files["doc"].filename`, `self.request.GET.get("f")`."""
    names = _chain(node)
    if "request" not in names:
        return False
    return any(name in REQUEST_INPUTS for name in names[names.index("request") + 1 :])


def _route_parameters(node: ast.FunctionDef | ast.AsyncFunctionDef) -> set[str]:
    """Parameters filled from the URL: `@app.route("/files/<name>")` -> {"name"}."""
    found: set[str] = set()
    for decorator in node.decorator_list:
        if not isinstance(decorator, ast.Call):
            continue
        for arg in decorator.args[:1]:
            if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                found |= {a or b for a, b in ROUTE_PARAMETER.findall(arg.value)}
    arguments = node.args
    names = {a.arg for a in [*arguments.posonlyargs, *arguments.args, *arguments.kwonlyargs]}
    return found & names


def _names_csrf_setting(target: ast.AST) -> bool:
    """`WTF_CSRF_ENABLED = ...`, `app.config["WTF_CSRF_ENABLED"] = ...`, `self.WTF_...`."""
    if isinstance(target, ast.Name | ast.Attribute):
        return _name(target) in CSRF_SETTINGS
    if isinstance(target, ast.Subscript):
        key = target.slice
        return isinstance(key, ast.Constant) and key.value in CSRF_SETTINGS
    return False


def _url_argument(node: ast.Call, name: str, owner: str) -> ast.expr | None:
    """The URL fetched by `requests.get(url)`, `httpx.request("GET", url)` or
    `urllib.request.urlopen(url)`; None for any other call."""
    if name == "urlopen":
        index = 0
    elif owner in HTTP_CLIENTS and name in HTTP_CLIENT_METHODS:
        index = 1 if name == "request" else 0
    else:
        return None
    if len(node.args) > index:
        return node.args[index]
    return _keyword(node, "url")


def _fixed_host(node: ast.AST) -> bool:
    """`f"https://api.example.com/users/{user_id}"`: the input only changes the path."""
    if isinstance(node, ast.JoinedStr):
        first = node.values[0] if node.values else None
    elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add | ast.Mod):
        first = node.left
        while isinstance(first, ast.BinOp) and isinstance(first.op, ast.Add):
            first = first.left
    elif isinstance(node, ast.Call) and _name(node.func) == "format":
        first = node.func.value if isinstance(node.func, ast.Attribute) else None
    else:
        return False
    return (
        isinstance(first, ast.Constant)
        and isinstance(first.value, str)
        and bool(FIXED_HOST.match(first.value))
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


def _is_on(node: ast.AST | None) -> bool:
    """`True` or `1` written in the code (`debug=True`, `debug=1`)."""
    return isinstance(node, ast.Constant) and node.value in (True, 1) and node.value is not False


def _imports_flask(tree: ast.Module) -> bool:
    """`import flask` or `from flask import ...` anywhere in the module."""
    for node in ast.walk(tree):
        if isinstance(node, ast.Import) and any(
            alias.name.split(".")[0] == "flask" for alias in node.names
        ):
            return True
        if isinstance(node, ast.ImportFrom) and (node.module or "").split(".")[0] == "flask":
            return True
    return False


def _is_constant_command(node: ast.AST) -> bool:
    """A command that cannot contain input: a constant string or a list of them."""
    if isinstance(node, ast.Constant):
        return True
    if isinstance(node, ast.List | ast.Tuple):
        return all(isinstance(item, ast.Constant) for item in node.elts)
    return False


class _Scope:
    """Every value assigned to each name in one function (or the module), in any branch."""

    def __init__(self, inputs: set[str] | None = None) -> None:
        self.assigned: dict[str, list[ast.expr]] = {}
        #: Parameters that come from the request (route parameters).
        self.inputs = inputs or set()

    def add(self, name: str, value: ast.expr) -> None:
        self.assigned.setdefault(name, []).append(value)


class _Visitor(ast.NodeVisitor):
    def __init__(self, path: Path) -> None:
        self.path = path
        self.findings: list[Finding] = []
        self.scopes = [_Scope()]
        #: The module imports Flask, so `app.run(debug=True)` starts its debugger (#99).
        self.uses_flask = False
        #: Names of the classes around the current node (`class TestingConfig`).
        self.classes: list[str] = []

    # --- scopes ---

    def _visit_function(self, node: ast.AST) -> None:
        routed = isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef)
        if routed:
            self._check_csrf_exempt(node)
        self.scopes.append(_Scope(_route_parameters(node) if routed else None))
        self.generic_visit(node)
        self.scopes.pop()

    visit_FunctionDef = _visit_function
    visit_AsyncFunctionDef = _visit_function
    visit_Lambda = _visit_function

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self._check_csrf_exempt(node)
        self.classes.append(node.name)
        self.generic_visit(node)
        self.classes.pop()

    def visit_Assign(self, node: ast.Assign) -> None:
        self.generic_visit(node)
        for target in node.targets:
            if isinstance(target, ast.Name):
                self.scopes[-1].add(target.id, node.value)
            if _names_csrf_setting(target) and _is_constant(node.value, False):
                self._report_csrf_off(node)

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

    # --- input from the web request ---

    def _from_request(self, node: ast.AST | None, depth: int = 0) -> bool:
        """True if `node` carries a value the client controls: part of the request
        (`request.args["f"]`, `request.files["doc"].filename`), a route parameter, or a
        variable assigned from one. A path or URL built from it keeps it; any other call is
        taken to check it."""
        if node is None or depth > MAX_DEPTH:
            return False
        if isinstance(node, ast.Name):
            scope = self.scopes[-1]
            return node.id in scope.inputs or any(
                self._from_request(value, depth + 1) for value in scope.assigned.get(node.id, [])
            )
        if isinstance(node, ast.Attribute | ast.Subscript | ast.Call):
            if _reads_request(node):
                return True
        if isinstance(node, ast.Attribute):  # `upload.filename`, where upload is input
            return self._from_request(node.value, depth + 1)
        if isinstance(node, ast.Call):
            if _name(node.func) not in KEEPING_CALLS:
                return False
            parts = [*node.args, *(k.value for k in node.keywords)]
            if isinstance(node.func, ast.Attribute):
                parts.append(node.func.value)
            return any(self._from_request(part, depth + 1) for part in parts)
        if isinstance(node, ast.JoinedStr):
            return any(
                self._from_request(part.value, depth + 1)
                for part in node.values
                if isinstance(part, ast.FormattedValue)
            )
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add | ast.Div | ast.Mod):
            return self._from_request(node.left, depth + 1) or self._from_request(
                node.right, depth + 1
            )
        if isinstance(node, ast.IfExp):
            return self._from_request(node.body, depth + 1) or self._from_request(
                node.orelse, depth + 1
            )
        return False

    def _fixed_url(self, node: ast.AST, depth: int = 0) -> bool:
        """`_fixed_host`, also through variables: `url = f"https://api.example.com/{id}"`."""
        if isinstance(node, ast.Name) and depth <= MAX_DEPTH:
            values = self.scopes[-1].assigned.get(node.id)
            return bool(values) and all(self._fixed_url(value, depth + 1) for value in values)
        return _fixed_host(node)

    # --- CSRF protection turned off ---

    def _check_csrf_exempt(self, node: ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
        for decorator in node.decorator_list:
            names = [decorator]
            if isinstance(decorator, ast.Call):  # `@method_decorator(csrf_exempt, ...)`
                names = [decorator.func, *decorator.args]
            if any(_name(name) == "csrf_exempt" for name in names):
                self._report_csrf_off(decorator)

    def _in_non_production_file(self) -> bool:
        """The file or the class around the node is for tests or local development."""
        places = [*(p.casefold() for p in self.path.parts[-3:]), *map(str.casefold, self.classes)]
        return any(word in place for place in places for word in NON_PRODUCTION_WORDS)

    def _report_csrf_off(self, node: ast.AST) -> None:
        """Turning CSRF off for tests or local development is normal: those are skipped."""
        if not self._in_non_production_file():
            self._report(CSRF_RULE, node)

    def _opens_input_path(self, node: ast.Call, name: str, owner: str) -> bool:
        first = node.args[0] if node.args else _keyword(node, "path")
        if name in FILE_FUNCTIONS.get(owner, ()) and (owner or isinstance(node.func, ast.Name)):
            return self._from_request(first)
        if isinstance(node.func, ast.Attribute):
            if name in PATH_METHODS:  # `(UPLOADS / name).read_text()`
                receiver = node.func.value
                return isinstance(receiver, ast.BinOp | ast.Call) and self._from_request(receiver)
            if name == "save":  # `upload.save(os.path.join(UPLOADS, upload.filename))`
                return self._from_request(node.func.value) and self._from_request(first)
        return False

    # --- rules ---

    def visit_Call(self, node: ast.Call) -> None:
        self.generic_visit(node)
        name, owner = _name(node.func), _owner(node.func)
        first = node.args[0] if node.args else None

        if self._opens_input_path(node, name, owner):
            self._report(PATH_RULE, node)

        # `app.config.update(WTF_CSRF_ENABLED=False)`
        if any(k.arg in CSRF_SETTINGS and _is_constant(k.value, False) for k in node.keywords):
            self._report_csrf_off(node)

        url = _url_argument(node, name, owner)
        if url is not None and not self._fixed_url(url) and self._from_request(url):
            self._report(SSRF_RULE, node)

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

        if (
            name == "run"
            and self.uses_flask
            and owner not in OTHER_RUNNERS
            and _is_on(_keyword(node, "debug"))
        ):
            if not self._in_non_production_file():
                self._report(DEBUG_RULE, node)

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
        self.uses_flask = _imports_flask(node)
        for webhook_rule, handler in _webhook_findings(node, self.path):
            self._report(webhook_rule, handler)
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
            return []  # not Python, or not readable: `source.broken_line` says it
        visitor = _Visitor(source.path)
        visitor.visit(tree)  # a RecursionError is reported by the runner as a check that failed
        return sorted(visitor.findings, key=lambda f: (f.line, f.rule_id))
