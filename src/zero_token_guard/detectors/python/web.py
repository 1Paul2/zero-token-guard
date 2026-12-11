"""Rules for web applications: what they open, what they fetch and how they are configured.

- ZTG-PY-006 `DEBUG = True` hardcoded in a settings file that is not a dev/test one, or a
  Flask app started with `app.run(debug=True)`, which turns on the interactive debugger.
- ZTG-PY-009 A file opened, sent, saved or deleted at a path taken from the request
  (`open(request.args["f"])`, `send_file(name)` for a route parameter, an upload saved under
  the client's file name).
- ZTG-PY-010 A URL taken from the request fetched by the server (`requests.get(url)`,
  `httpx`, `urlopen`), unless the scheme and host are written in the code.
- ZTG-PY-011 CSRF protection turned off: Django's `@csrf_exempt`, Flask-WTF's
  `WTF_CSRF_ENABLED = False`. Test and development settings are not reported.
- ZTG-PY-017 A redirect to an address taken from the request
  (`redirect(request.args.get("next"))`), unless it is a path of the site or it is checked.
- ZTG-PY-018 A tar archive extracted without `filter="data"`: a file called `../../.bashrc`
  inside it is written outside of the folder. `zipfile` already cleans the names.
- ZTG-PY-026 Django's `ALLOWED_HOSTS = ["*"]` in production settings. Medium severity.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

from zero_token_guard.detectors.common.files import for_development, inside_project
from zero_token_guard.detectors.python.context import Context
from zero_token_guard.detectors.python.nodes import (
    is_constant,
    is_on,
    keyword_value,
    name_of,
    owner_of,
)
from zero_token_guard.detectors.python.rule import python_rule
from zero_token_guard.findings import Severity
from zero_token_guard.rules import Rule

DEBUG_RULE = python_rule(
    "ZTG-PY-006",
    "Debug mode hardcoded on",
    "CWE-489",
    "A02",
    "read DEBUG from an environment variable and keep it False in production",
    "Django_Security_Cheat_Sheet",
)
PATH_RULE = python_rule(
    "ZTG-PY-009",
    "Path traversal",
    "CWE-22",
    "A01",
    "keep only the file name (secure_filename, os.path.basename) and serve it from a fixed "
    "folder, e.g. send_from_directory(folder, name)",
    "Input_Validation_Cheat_Sheet",
)
SSRF_RULE = python_rule(
    "ZTG-PY-010",
    "Server-side request forgery",
    "CWE-918",
    "A01",
    "never fetch a URL taken from the request; keep a fixed base URL or check the host "
    "against a list of allowed hosts",
    "Server_Side_Request_Forgery_Prevention_Cheat_Sheet",
)
CSRF_RULE = python_rule(
    "ZTG-PY-011",
    "CSRF protection turned off",
    "CWE-352",
    "A01",
    "keep CSRF protection on; an API that does not use cookies can send its token in a header",
    "Cross-Site_Request_Forgery_Prevention_Cheat_Sheet",
)

REDIRECT_RULE = python_rule(
    "ZTG-PY-017",
    "Redirect to an address chosen by the user",
    "CWE-601",
    "A01",
    "redirect only to paths of your site (url_for), or check the host of the address; in "
    "Django use url_has_allowed_host_and_scheme",
    "Unvalidated_Redirects_and_Forwards_Cheat_Sheet",
)

ARCHIVE_RULE = python_rule(
    "ZTG-PY-018",
    "Archive extracted without checking its paths",
    "CWE-22",
    "A01",
    'use extractall(folder, filter="data"), which refuses files outside of the folder',
    "Input_Validation_Cheat_Sheet",
)

HOSTS_RULE = python_rule(
    "ZTG-PY-026",
    "Django site that answers to any name",
    "CWE-1188",
    "A02",
    'write the names of your site: ALLOWED_HOSTS = ["example.com"]',
    "Django_Security_Cheat_Sheet",
    Severity.MEDIUM,
)

WEBHOOK_RULE = python_rule(
    "ZTG-PY-027",
    "Webhook accepted without checking the provider signature",
    "CWE-345",
    "A08",
    "verify the signature before trusting the event: stripe.Webhook.construct_event, "
    "hmac.compare_digest, or your provider's verify helper",
    "Input_Validation_Cheat_Sheet",
)
#: The same rule at medium severity, for webhook handlers that are not a known
#: payment provider's (see the JS twin, ZTG-JS-022).
WEBHOOK_RULE_MEDIUM = python_rule(
    "ZTG-PY-028",
    "Webhook accepted without checking the provider signature",
    "CWE-345",
    "A08",
    "verify the signature before trusting the event (HMAC comparison, "
    "constant-time, against the provider's secret)",
    "Input_Validation_Cheat_Sheet",
    Severity.MEDIUM,
)

#: Functions of a program that checks the files of an archive by itself.
ARCHIVE_CHECK = re.compile(
    r"relative_to|common(?:path|prefix)|within|safe|check_?path", re.IGNORECASE
)
REDIRECT_CALLS = frozenset(
    {"redirect", "HttpResponseRedirect", "HttpResponsePermanentRedirect", "RedirectResponse"}
)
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
HTTP_CLIENTS = frozenset({"requests", "httpx", "aiohttp"})
#: Classes of those modules whose objects fetch too: `async with httpx.AsyncClient() as client`.
CLIENT_CLASSES = {
    "Session": "requests",
    "Client": "httpx",
    "AsyncClient": "httpx",
    "ClientSession": "aiohttp",
}
HTTP_CLIENT_METHODS = frozenset(
    {"get", "post", "put", "patch", "delete", "head", "options", "request", "stream"}
)
#: Settings that turn CSRF protection off when set to False (Flask-WTF).
CSRF_SETTINGS = frozenset({"WTF_CSRF_ENABLED", "WTF_CSRF_CHECK_DEFAULT"})
#: `run(debug=True)` of these is not Flask's debugger (`asyncio.run(main(), debug=True)`).
OTHER_RUNNERS = frozenset({"asyncio", "uvicorn", "subprocess", "trio", "anyio"})


def check_call(node: ast.Call, name: str, owner: str, context: Context) -> None:
    if _opens_input_path(node, name, owner, context):
        context.report(PATH_RULE, node)

    # `app.config.update(WTF_CSRF_ENABLED=False)`
    if any(k.arg in CSRF_SETTINGS and is_constant(k.value, False) for k in node.keywords):
        _report_csrf_off(node, context)

    url = _url_argument(node, name, owner, context)
    if url is not None and not context.fixed_url(url) and context.from_request(url):
        context.report(SSRF_RULE, node)

    if name in {"extractall", "extract"} and "tarfile" in context.modules:
        if _is_tar(node, context) and _without_filter(node, context):
            context.report(ARCHIVE_RULE, node)

    if name in REDIRECT_CALLS:
        address = node.args[0] if node.args else keyword_value(node, "url")
        address = address or keyword_value(node, "location")
        if context.from_request(address) and not context.stays_in_site(address):
            context.report(REDIRECT_RULE, node)

    if (
        name == "run"
        and "flask" in context.modules
        and owner not in OTHER_RUNNERS
        and is_on(keyword_value(node, "debug"))
    ):
        if not context.in_non_production_file():
            context.report(DEBUG_RULE, node)


def check_definition(
    node: ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef, context: Context
) -> None:
    for decorator in node.decorator_list:
        names = [decorator]
        if isinstance(decorator, ast.Call):  # `@method_decorator(csrf_exempt, ...)`
            names = [decorator.func, *decorator.args]
        if any(name_of(name) == "csrf_exempt" for name in names):
            _report_csrf_off(decorator, context)


def check_assignment(node: ast.Assign, target: ast.expr, context: Context) -> None:
    if _names_csrf_setting(target) and is_constant(node.value, False):
        _report_csrf_off(node, context)


def check_module(node: ast.Module, context: Context) -> None:
    for rule, handler in _webhook_findings(node, context):
        context.report(rule, handler)
    if not _is_production_settings(context.path):
        return
    for statement in node.body:
        if isinstance(statement, ast.Assign) and is_constant(statement.value, True):
            if any(isinstance(t, ast.Name) and t.id == "DEBUG" for t in statement.targets):
                context.report(DEBUG_RULE, statement)
        if isinstance(statement, ast.Assign) and isinstance(statement.value, ast.List | ast.Tuple):
            if any(is_constant(item) and item.value == "*" for item in statement.value.elts):
                if any(name_of(target) == "ALLOWED_HOSTS" for target in statement.targets):
                    context.report(HOSTS_RULE, statement)


# --- webhooks without a signature check (ZTG-PY-027/028, CWE-345, #208) -----------------------
# Recognition is handler-scoped (redesigned after the #217 review): a *route* handler
# qualifies by its decorator path, by the file's last path segments, or by provider event
# fields in its own body — a non-route function named like `create_stripe_customer` never
# qualifies. The signature check must be in the handler or a same-file function it calls.

WEBHOOK_WORD = re.compile(r"webhook|stripe|github|paypal|clerk", re.IGNORECASE)
PAYMENT_PROVIDER = re.compile(r"stripe|paypal", re.IGNORECASE)
PAYMENT_EVENT = re.compile(
    r"(?:event|payload|data|body)[\"']?\s*(?:\[|\.|\.get\()\s*[\"']?type[\"']?[^\n]{0,80}"
    r"(?:checkout\.session\.completed|payment_intent|invoice\.|charge\.)",
    re.IGNORECASE,
)
#: Routing decorator names (`@app.post(...)`, `@router.api_route(...)`).
ROUTING_METHODS = frozenset(
    {"route", "post", "get", "put", "delete", "patch", "api_route", "websocket"}
)


def _path_tail(path: Path, segments: int = 3) -> str:
    """The file's last path segments: enough for `webhooks/stripe.py`, never an ancestor
    folder's name from an absolute path."""
    parts = [part for part in path.parts if part not in ("/", "\\")]
    return "/".join(parts[-segments:]) if parts else str(path)


def _route_strings(node: ast.FunctionDef | ast.AsyncFunctionDef) -> list[str]:
    routes: list[str] = []
    for dec in node.decorator_list:
        if not isinstance(dec, ast.Call):
            continue
        for arg in dec.args:
            if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                routes.append(arg.value)
    return routes


def _is_route_handler(node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for dec in node.decorator_list:
        target = dec.func if isinstance(dec, ast.Call) else dec
        if name_of(target) in ROUTING_METHODS:
            return True
    return False


def _body_uses_event(node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    """True when the handler body reads a *provider event*: a webhook signature/event
    header name, or the event's `type` read from the payload. Generic request access
    (`request.args`, `.json()` on a response) is not an event (#217 regression)."""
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
        if isinstance(child, ast.Call) and name_of(child.func) == "get":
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
                called = name_of(node.func).casefold()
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
    tree: ast.Module, context: Context
) -> list[tuple[Rule, ast.FunctionDef | ast.AsyncFunctionDef]]:
    """(rule, handler) per unverified webhook route handler (redesigned, #217 review)."""
    tail = _path_tail(context.path)
    functions: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            functions.setdefault(node.name, node)
    svix_imported = "svix" in context.modules
    out: list[tuple[Rule, ast.FunctionDef | ast.AsyncFunctionDef]] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            continue
        if not _is_route_handler(node):
            continue
        routes = " ".join(_route_strings(node))
        payment = bool(PAYMENT_PROVIDER.search(routes) or PAYMENT_PROVIDER.search(tail))
        if not (WEBHOOK_WORD.search(routes) or WEBHOOK_WORD.search(tail) or _body_uses_event(node)):
            continue
        if svix_imported or _checks_signature_in_scope([node]):
            continue
        called: set[str] = set()
        for child in ast.walk(node):
            if isinstance(child, ast.Call):
                called_name = name_of(child.func)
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


def _report_csrf_off(node: ast.AST, context: Context) -> None:
    """Turning CSRF off for tests or local development is normal: those are skipped."""
    if not context.in_non_production_file():
        context.report(CSRF_RULE, node)


def _opens_input_path(node: ast.Call, name: str, owner: str, context: Context) -> bool:
    first = node.args[0] if node.args else keyword_value(node, "path")
    if name in FILE_FUNCTIONS.get(owner, ()) and (owner or isinstance(node.func, ast.Name)):
        return context.from_request(first)
    if isinstance(node.func, ast.Attribute):
        if name in PATH_METHODS:  # `(UPLOADS / name).read_text()`
            receiver = node.func.value
            return isinstance(receiver, ast.BinOp | ast.Call) and context.from_request(receiver)
        if name == "save":  # `upload.save(os.path.join(UPLOADS, upload.filename))`
            return context.from_request(node.func.value) and context.from_request(first)
    return False


def _is_tar(node: ast.Call, context: Context) -> bool:
    """The object before the point comes from `tarfile.open(...)`. For a parameter, its name or
    its type has to say it: `def unpack(tar: tarfile.TarFile)`."""
    receiver = node.func.value if isinstance(node.func, ast.Attribute) else None
    if not isinstance(receiver, ast.Name):
        return isinstance(receiver, ast.Call) and owner_of(receiver.func) == "tarfile"
    values = context.values_of(receiver.id)
    if values:
        return any(
            isinstance(v, ast.Call) and owner_of(v.func) in {"tarfile", "TarFile"} for v in values
        )
    kind = context.scopes[-1].parameters.get(receiver.id)
    return "tar" in receiver.id.casefold() or kind is not None and name_of(kind) == "TarFile"


def _without_filter(node: ast.Call, context: Context) -> bool:
    chosen = keyword_value(node, "filter")
    if chosen is not None:
        return (
            is_constant(chosen)
            and chosen.value == "fully_trusted"
            or (name_of(chosen) == "fully_trusted_filter")
        )
    members = keyword_value(node, "members")
    checked = isinstance(members, ast.Call) and name_of(members.func) != "getmembers"
    return not checked and not any(map(ARCHIVE_CHECK.search, context.called_names()))


def _names_csrf_setting(target: ast.AST) -> bool:
    """`WTF_CSRF_ENABLED = ...`, `app.config["WTF_CSRF_ENABLED"] = ...`, `self.WTF_...`."""
    if isinstance(target, ast.Name | ast.Attribute):
        return name_of(target) in CSRF_SETTINGS
    if isinstance(target, ast.Subscript):
        key = target.slice
        return isinstance(key, ast.Constant) and key.value in CSRF_SETTINGS
    return False


# Correccion - Poll: tambien los clientes guardados en una variable o abiertos con `with`
def _url_argument(node: ast.Call, name: str, owner: str, context: Context) -> ast.expr | None:
    """The URL fetched by `requests.get(url)`, `httpx.request("GET", url)`, `client.get(url)` or
    `urllib.request.urlopen(url)`; None for any other call."""
    if name == "urlopen":
        index = 0
    elif name in HTTP_CLIENT_METHODS and (owner in HTTP_CLIENTS or _is_client(node, context)):
        index = 1 if name == "request" else 0
    else:
        return None
    if len(node.args) > index:
        return node.args[index]
    return keyword_value(node, "url")


def _is_client(node: ast.Call, context: Context) -> bool:
    """The object before the point is an HTTP client: `httpx.Client().get(url)`, a variable
    that keeps one, or a parameter of that type (`client: httpx.AsyncClient`)."""
    receiver = node.func.value if isinstance(node.func, ast.Attribute) else None
    if isinstance(receiver, ast.Name):
        kind = context.scopes[-1].parameters.get(receiver.id)
        if kind is not None and _client_class(kind, context):
            return True
        return any(_makes_client(value, context) for value in context.values_of(receiver.id))
    return receiver is not None and _makes_client(receiver, context)


def _makes_client(node: ast.AST, context: Context) -> bool:
    if not isinstance(node, ast.Call) or not _client_class(node.func, context):
        return False
    # With a base URL the calls have only the path: `AsyncClient(base_url=API_URL)`.
    return keyword_value(node, "base_url") is None and not node.args


def _client_class(node: ast.AST, context: Context) -> bool:
    module = CLIENT_CLASSES.get(name_of(node))
    if isinstance(node, ast.Attribute):
        return module == name_of(node.value)
    # `Session` is also the name of the connection to a database in SQLAlchemy.
    return module in context.modules and not context.modules & {"sqlalchemy", "sqlmodel"}


# Correccion - Poll: las carpetas fuera del proyecto ya no deciden si es de desarrollo
def _is_production_settings(path: Path) -> bool:
    """`settings.py`, `prod.py`, `config/production.py`... but not dev or test settings."""
    parts = [part.casefold() for part in inside_project(path).parts[-3:]]
    name = path.stem.casefold()
    looks_like_settings = any(
        word in name for word in ("settings", "config", "prod", "production", "base")
    ) or any(part in {"settings", "config"} for part in parts[:-1])
    if not looks_like_settings:
        return False
    return not for_development(path)
