"""Rules for web applications: what they open, what they fetch and how they are configured.

- ZTG-PY-006 `DEBUG = True` hardcoded in a settings file that is not a dev/test one, or a
  Flask app started with `app.run(debug=True)`, which turns on the interactive debugger.
- ZTG-PY-009 A file opened, sent, saved or deleted at a path taken from the request
  (`open(request.args["f"])`, `send_file(name)` for a route parameter, an upload saved under
  the client's file name).
- ZTG-PY-010 A URL taken from the request fetched by the server (`requests.get(url)`,
  `httpx`, `urlopen`), unless the scheme and host are written in the code.
- ZTG-PY-011 CSRF protection turned off: Django's `@csrf_exempt`, Flask-WTF's
  `WTF_CSRF_ENABLED = False`. Test and development settings are not reported, and neither is a
  webhook that checks the signature of the message.
- ZTG-PY-017 A redirect to an address taken from the request
  (`redirect(request.args.get("next"))`), unless it is a path of the site or it is checked.
- ZTG-PY-018 A tar archive extracted without `filter="data"`: a file called `../../.bashrc`
  inside it is written outside of the folder. `zipfile` already cleans the names.
- ZTG-PY-026 Django's `ALLOWED_HOSTS = ["*"]` in production settings. Medium severity.
- ZTG-PY-027 CORS open to every site with credentials: FastAPI and Starlette's
  `CORSMiddleware`, Flask-CORS and django-cors-headers. These send back the site that asks, so
  any page can read the answers for a logged-in user. `*` without credentials is fine.
- ZTG-PY-037 The whole request saved in the database: `User(**request.json)`,
  `User.objects.create(**request.POST.dict())`, `insert_one(request.get_json())`, or `setattr`
  in a loop over the fields of the request. The client can then set any field, such as
  `is_admin`. Pydantic models, forms and serializers check the fields and are not reported.
- ZTG-PY-041 A ZIP or TAR file of the request read without looking at the size of its entries:
  a small upload can unpack to gigabytes. Medium severity.
- ZTG-PY-042 A `Limiter(...)` of Flask-Limiter or SlowAPI that the file never uses: no route has
  `@limiter.limit(...)` and it has no `default_limits`, so nothing is limited.
- ZTG-PY-038 A Django form or serializer with `fields = "__all__"`, which accepts every column
  of the model. Medium severity.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

from zero_token_guard.detectors.common.files import for_development, inside_project
from zero_token_guard.detectors.python.checks import checks_sender
from zero_token_guard.detectors.python.context import Context
from zero_token_guard.detectors.python.nodes import (
    is_constant,
    is_on,
    keyword_value,
    name_chain,
    name_of,
    owner_of,
)
from zero_token_guard.detectors.python.rule import python_rule
from zero_token_guard.findings import Severity

MASS_RULE = python_rule(
    "ZTG-PY-037",
    "Whole request saved to the database",
    "CWE-915",
    "A08",
    "pick the fields you expect, User(email=data['email']), or check the body with a schema",
    "Mass_Assignment_Cheat_Sheet",
)
ALL_FIELDS_RULE = python_rule(
    "ZTG-PY-038",
    "Form or serializer that accepts every field",
    "CWE-915",
    "A08",
    'list the fields that users may change: fields = ["name", "email"]',
    "Mass_Assignment_Cheat_Sheet",
    Severity.MEDIUM,
)
ARCHIVE_SIZE_RULE = python_rule(
    "ZTG-PY-041",
    "Archive from the request read without a size limit",
    "CWE-409",
    "A06",
    "add up file_size of infolist() and refuse the archive above a limit before reading it",
    "File_Upload_Cheat_Sheet",
    Severity.MEDIUM,
)
UNUSED_LIMIT_RULE = python_rule(
    "ZTG-PY-042",
    "Rate limit defined but never used",
    "CWE-770",
    "A06",
    'decorate the routes with @limiter.limit("5/minute"), or give the Limiter default_limits',
    "Denial_of_Service_Cheat_Sheet",
)
#: Names that show a limit of size: `item.file_size`, `MAX_UNPACKED_SIZE`.
SIZE_CHECK = re.compile(r"file_size|compress_size|uncompressed|max\w*size|size\w*limit", re.I)
#: The parts of the request that hold every field that the client sends.
WHOLE_REQUEST = frozenset(
    {"json", "get_json", "form", "POST", "GET", "data", "values", "args", "dict", "to_dict"}
)
#: Calls that save the dict they get as a whole: `insert_one(data)`, `bulk_create(...)`.
SAVING_CALLS = frozenset({"insert", "insert_one", "insert_many", "update_one", "update_many"})
#: Calls of Django and SQLAlchemy that take the fields as `**data`.
KEYWORD_SAVES = frozenset({"create", "update", "get_or_create", "update_or_create"})
#: Classes that check the fields they get: pydantic models, forms, serializers.
CHECKING_CLASS = re.compile(
    r"(?:Schema|Form|Serializer|Request|Body|Input|Payload|In|Create|Update|Params|Query|Dto|DTO)$"
)
CHECKING_BASES = re.compile(r"BaseModel|Schema|Form|Serializer|TypedDict|NamedTuple")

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

CORS_RULE = python_rule(
    "ZTG-PY-027",
    "CORS open to every site, with credentials",
    "CWE-942",
    "A02",
    'list the sites that may call the API: allow_origins=["https://app.example.com"]; keep "*" '
    "only for a public API without cookies",
    "HTML5_Security_Cheat_Sheet",
)

#: Regular expressions for origins that match every site: `.*`, `^.+$`.
ANY_ORIGIN_REGEX = re.compile(r"\^?\.[*+]\$?")
#: Flask-CORS: `CORS(app, ...)` and `@cross_origin(...)`.
FLASK_CORS_CALLS = frozenset({"CORS", "cross_origin"})
#: django-cors-headers: allow every site (the second name is the one of version 2).
DJANGO_CORS_ALL = frozenset({"CORS_ALLOW_ALL_ORIGINS", "CORS_ORIGIN_ALLOW_ALL"})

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

    if _opens_uploaded_archive(node, name, owner, context) and not _checks_sizes(context):
        if not context.in_non_production_file():
            context.report(ARCHIVE_SIZE_RULE, node)

    if _saves_whole_request(node, name, owner, context) and not context.in_non_production_file():
        context.report(MASS_RULE, node)

    if _opens_cors(node, name, context) and not context.in_non_production_file():
        context.report(CORS_RULE, node)

    if (
        name == "run"
        and "flask" in context.modules
        and owner not in OTHER_RUNNERS
        and is_on(keyword_value(node, "debug"))
    ):
        if not context.in_non_production_file():
            context.report(DEBUG_RULE, node)


# Correccion - Poll: un webhook que comprueba la firma necesita `csrf_exempt` (#208)
def check_definition(
    node: ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef, context: Context
) -> None:
    for decorator in node.decorator_list:
        names = [decorator]
        if isinstance(decorator, ast.Call):  # `@method_decorator(csrf_exempt, ...)`
            names = [decorator.func, *decorator.args]
        if any(name_of(name) == "csrf_exempt" for name in names):
            if checks_sender(ast.walk(node)):
                continue  # a webhook: the provider has no token of the site, and signs instead
            _report_csrf_off(decorator, context)


def check_assignment(node: ast.Assign, target: ast.expr, context: Context) -> None:
    if _names_csrf_setting(target) and is_constant(node.value, False):
        _report_csrf_off(node, context)
    # `class Meta: fields = "__all__"` of a ModelForm or a ModelSerializer
    if name_of(target) == "fields" and is_constant(node.value) and node.value.value == "__all__":
        outer = context.classes[-2] if len(context.classes) > 1 else ""
        if context.classes[-1:] == ["Meta"] and not re.search(r"Filter|Admin|Table", outer):
            if not context.in_non_production_file():
                context.report(ALL_FIELDS_RULE, node)


def check_module(node: ast.Module, context: Context) -> None:
    _check_django_cors(node, context)
    if context.modules & {"flask_limiter", "slowapi"} and not context.in_non_production_file():
        _check_unused_limiter(node, context)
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


def _opens_cors(node: ast.Call, name: str, context: Context) -> bool:
    """`app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True)`, also
    `Middleware(CORSMiddleware, ...)`; `CORS(app, supports_credentials=True)` (Flask-CORS
    allows every site unless `origins` says otherwise)."""
    middleware = name == "CORSMiddleware" or any(
        name_of(arg) == "CORSMiddleware" for arg in node.args[:1]
    )
    if middleware:
        if not is_on(keyword_value(node, "allow_credentials")):
            return False
        regex = keyword_value(node, "allow_origin_regex")
        return _any_origin(keyword_value(node, "allow_origins")) or (
            is_constant(regex) and bool(ANY_ORIGIN_REGEX.fullmatch(str(regex.value)))
        )
    if name in FLASK_CORS_CALLS and "flask_cors" in context.modules:
        if not is_on(keyword_value(node, "supports_credentials")):
            return False
        origins = keyword_value(node, "origins")
        if origins is not None:
            return _any_origin(origins)
        # `resources={r"/api/*": {"origins": "https://app.example.com"}}` limits the sites.
        resources = keyword_value(node, "resources")
        return resources is None or all(
            _any_origin(value)
            for item in ast.walk(resources)
            if isinstance(item, ast.Dict)
            for key, value in zip(item.keys, item.values, strict=True)
            if is_constant(key) and key.value == "origins"
        )
    return False


def _any_origin(node: ast.AST | None) -> bool:
    """`"*"`, `["*"]` or `r".*"`; a list of sites or a variable is not known to be open."""
    if isinstance(node, ast.List | ast.Tuple | ast.Set):
        return any(_any_origin(item) for item in node.elts)
    if is_constant(node) and isinstance(node.value, str):
        return node.value == "*" or bool(ANY_ORIGIN_REGEX.fullmatch(node.value))
    return False


def _check_django_cors(node: ast.Module, context: Context) -> None:
    """django-cors-headers: `CORS_ALLOW_ALL_ORIGINS = True` with `CORS_ALLOW_CREDENTIALS = True`
    in the same settings file. Development settings are not reported."""
    allow_all: ast.Assign | None = None
    credentials = False
    for statement in node.body:
        if not (isinstance(statement, ast.Assign) and is_on(statement.value)):
            continue
        names = {name_of(target) for target in statement.targets}
        if names & DJANGO_CORS_ALL:
            allow_all = statement
        credentials = credentials or "CORS_ALLOW_CREDENTIALS" in names
    if allow_all is not None and credentials and not context.in_non_production_file():
        context.report(CORS_RULE, allow_all)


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


def _saves_whole_request(node: ast.Call, name: str, owner: str, context: Context) -> bool:
    """`User(**request.json)`, `objects.create(**request.POST.dict())`, `insert_one(data)` for
    `data = request.get_json()`, `user.__dict__.update(request.json)`."""
    if name == "setattr":
        return _setattr_over_request(node, context)
    values = []
    if name[:1].isupper() or name in KEYWORD_SAVES:  # `User(**data)`, `create(**data)`
        values = [keyword.value for keyword in node.keywords if keyword.arg is None]
    if name in SAVING_CALLS or name == "update" and owner == "__dict__":
        values += node.args
        for arg in node.args:  # `update_one(query, {"$set": request.json})`
            if isinstance(arg, ast.Dict):
                pairs = zip(arg.keys, arg.values, strict=True)
                values += [
                    value for key, value in pairs if is_constant(key) and key.value == "$set"
                ]
    elif name[:1].isupper() and _checks_fields(name, context):
        return False
    return any(_whole_request(value, context) for value in values)


def _checks_fields(name: str, context: Context) -> bool:
    """A pydantic model, a form or a serializer, which keeps only the fields that it names."""
    if CHECKING_CLASS.search(name):
        return True
    definition = context.class_definitions.get(name)
    bases = [name_of(base) for base in definition.bases] if definition else []
    return any(CHECKING_BASES.search(base) for base in bases)


def _whole_request(node: ast.AST, context: Context, depth: int = 0) -> bool:
    """`request.json`, `request.get_json()`, `request.POST.dict()`, `await request.json()`, a
    FastAPI parameter typed `dict`, or a name that holds one of them. Not a field of them."""
    if depth > 4:
        return False
    if isinstance(node, ast.Await):
        return _whole_request(node.value, context, depth + 1)
    if isinstance(node, ast.Name):
        annotation = context.scopes[-1].parameters.get(node.id)
        if node.id in context.scopes[-1].inputs and name_of(annotation) in {"dict", "Dict"}:
            return True
        values = context.values_of(node.id)
        return any(_whole_request(value, context, depth + 1) for value in values)
    names = name_chain(node)
    if isinstance(node, ast.Subscript) or "request" not in names:
        return False
    return names[-1] in WHOLE_REQUEST


def _setattr_over_request(node: ast.Call, context: Context) -> bool:
    """`for key, value in request.json.items(): setattr(user, key, value)`"""
    if len(node.args) != 3 or not isinstance(node.args[1], ast.Name):
        return False
    key = node.args[1].id
    for loop in context.nodes:
        if not isinstance(loop, ast.For | ast.AsyncFor):
            continue
        targets = {child.id for child in ast.walk(loop.target) if isinstance(child, ast.Name)}
        if key not in targets or not any(child is node for child in ast.walk(loop)):
            continue
        source = loop.iter
        if isinstance(source, ast.Call) and name_of(source.func) in {"items", "keys"}:
            source = getattr(source.func, "value", source)
        return _whole_request(source, context)
    return False


def _opens_uploaded_archive(node: ast.Call, name: str, owner: str, context: Context) -> bool:
    """`zipfile.ZipFile(request.files["file"])`, `tarfile.open(fileobj=upload.file)`."""
    if name == "ZipFile" and owner in {"zipfile", ""} and "zipfile" in context.modules:
        source = node.args[0] if node.args else keyword_value(node, "file")
    elif name == "open" and owner == "tarfile":
        source = keyword_value(node, "fileobj") or (node.args[0] if node.args else None)
    else:
        return False
    return context.from_request(source)


def _checks_sizes(context: Context) -> bool:
    return any(
        isinstance(node, ast.Attribute)
        and SIZE_CHECK.search(node.attr)
        or isinstance(node, ast.Name)
        and SIZE_CHECK.search(node.id)
        for node in context.nodes
    )


def _check_unused_limiter(node: ast.Module, context: Context) -> None:
    """`limiter = Limiter(get_remote_address, app=app)`, and no `@limiter.limit(...)`."""
    for statement in node.body:
        if not isinstance(statement, ast.Assign) or not isinstance(statement.value, ast.Call):
            continue
        call = statement.value
        if name_of(call.func) != "Limiter" or len(statement.targets) != 1:
            continue
        if keyword_value(call, "default_limits") or keyword_value(call, "application_limits"):
            continue
        name = name_of(statement.targets[0])
        uses = [
            child
            for child in context.nodes
            if isinstance(child, ast.Name) and child.id == name and isinstance(child.ctx, ast.Load)
        ]
        if not uses:
            context.report(UNUSED_LIMIT_RULE, statement)
