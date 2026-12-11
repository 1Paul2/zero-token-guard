"""Rules for passwords, sessions and permissions.

- ZTG-PY-014 A password stored with a fast hash (`hashlib.md5(password.encode())`, also SHA-256
  and SHA-512), bcrypt with few rounds, or PBKDF2 with few iterations. Files, ETags and calls
  with `usedforsecurity=False` are not reported.
- ZTG-PY-015 A session token (JWT) read without checking its signature, or with the algorithm
  `none`, in a file that never checks one.
- ZTG-PY-016 A session token that does not expire. Medium severity.
- ZTG-PY-022 A check of permissions that passes when it raises an error: the `except` around
  `verify(user)` is empty and the function goes on, or it returns `True`. Other empty `except`
  are the work of a linter.
- ZTG-PY-028 A cookie sent without encryption: `SESSION_COOKIE_SECURE = False` or
  `CSRF_COOKIE_SECURE = False` in settings that are not for development, or `set_cookie` of a
  session or token cookie with `secure=False` or with `samesite="None"` and no `secure=True`.
- ZTG-PY-029 A session cookie that the scripts of the page can read:
  `SESSION_COOKIE_HTTPONLY = False`, or `set_cookie("session", ..., httponly=False)`. One XSS is
  then enough to steal the session. CSRF cookies are meant to be read and are not reported.
- ZTG-PY-034 A signature or a secret compared with `==` or `!=`: an HMAC of the request
  (`hmac.new(...).hexdigest()`), or a value of the request compared with a key of the server
  (`API_KEY`, `settings.WEBHOOK_SECRET`). The time of the answer tells how much was right.
- ZTG-PY-039 An OAuth login without `state`: an authorization URL or its parameters written by
  hand (`response_type=code`, `client_id`), or a callback that exchanges the `code`, in a file
  that never sends nor checks a `state`; also a constant `state`. Authlib and
  requests-oauthlib send it themselves.
- ZTG-PY-040 A WebSocket (FastAPI `@app.websocket`, Flask-SocketIO `@socketio.on("connect")`,
  Django Channels consumers) that looks at no token, cookie, session or user, in a file whose
  HTTP routes do check the login: their checks do not apply to the socket.
"""

from __future__ import annotations

import ast
import re

from zero_token_guard.detectors.common.names import (
    PROTOCOL_NAME,
    is_password_name,
    is_secret_name,
    is_security_check,
    is_session_name,
)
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

PASSWORD_RULE = python_rule(
    "ZTG-PY-014",
    "Password stored with a fast hash",
    "CWE-916",
    "A04",
    "use a slow hash made for passwords: argon2-cffi, bcrypt (12 rounds) or hashlib.scrypt",
    "Password_Storage_Cheat_Sheet",
)

SIGNATURE_RULE = python_rule(
    "ZTG-PY-015",
    "Session token accepted without checking its signature",
    "CWE-347",
    "A04",
    'check the signature with a fixed algorithm: jwt.decode(token, key, algorithms=["HS256"])',
    "JSON_Web_Token_for_Java_Cheat_Sheet",
)
TIMING_RULE = python_rule(
    "ZTG-PY-034",
    "Signature or secret compared with ==",
    "CWE-208",
    "A04",
    "compare with hmac.compare_digest(given, expected), which takes the same time for any value",
    "Authentication_Cheat_Sheet",
)

STATE_RULE = python_rule(
    "ZTG-PY-039",
    "OAuth login without state",
    "CWE-352",
    "A01",
    "send a random state with the login, keep it in the session and compare it in the callback",
    "OAuth2_Cheat_Sheet",
)
AUTHORIZATION = re.compile(r"response_type=(?:code|token)\b")
CONSTANT_STATE = re.compile(r"[?&]state=(?!\{)[\w-]+(?=&|$)")

SOCKET_RULE = python_rule(
    "ZTG-PY-040",
    "WebSocket without login",
    "CWE-306",
    "A07",
    "check the token or the session cookie of the request when the socket connects",
    "WebSocket_Security_Cheat_Sheet",
)
SOCKET_AUTH = re.compile(
    r"token|cookie|session|auth|jwt|verify|credential|origin|login|user|api_?key|permission",
    re.IGNORECASE,
)
CONSUMERS = frozenset(
    {"WebsocketConsumer", "AsyncWebsocketConsumer", "JsonWebsocketConsumer",
     "AsyncJsonWebsocketConsumer"}
)  # fmt: skip

EXPIRY_RULE = python_rule(
    "ZTG-PY-016",
    "Session token that does not expire",
    "CWE-613",
    "A07",
    'add an "exp" date to the token, and do not turn off its check',
    "Session_Management_Cheat_Sheet",
    Severity.MEDIUM,
)

FAILS_OPEN_RULE = python_rule(
    "ZTG-PY-022",
    "Security check that passes when it fails",
    "CWE-636",
    "A10",
    "deny the access in the except: return False, or let the error continue",
    "Authorization_Cheat_Sheet",
)

SECURE_RULE = python_rule(
    "ZTG-PY-028",
    "Cookie sent without encryption",
    "CWE-614",
    "A02",
    "keep the Secure flag on (SESSION_COOKIE_SECURE = True, set_cookie(..., secure=True)); turn "
    "it off only in development settings",
    "Session_Management_Cheat_Sheet",
)
HTTPONLY_RULE = python_rule(
    "ZTG-PY-029",
    "Session cookie that scripts can read",
    "CWE-1004",
    "A02",
    "keep HttpOnly on for session and token cookies: set_cookie(..., httponly=True)",
    "Session_Management_Cheat_Sheet",
)

#: Settings of Django and Flask (also Flask-Login's remember cookie) that turn a flag off.
COOKIE_SETTINGS = {
    "SESSION_COOKIE_SECURE": SECURE_RULE,
    "CSRF_COOKIE_SECURE": SECURE_RULE,
    "REMEMBER_COOKIE_SECURE": SECURE_RULE,
    "SESSION_COOKIE_HTTPONLY": HTTPONLY_RULE,
    "REMEMBER_COOKIE_HTTPONLY": HTTPONLY_RULE,
}

#: Modules that read and write JWT (PyJWT and python-jose).
JWT_MODULES = frozenset({"jwt", "jose"})
OLD_HASHES = frozenset({"md5", "sha1"})
FAST_HASHES = OLD_HASHES | {
    "sha224", "sha256", "sha384", "sha512", "sha3_224", "sha3_256", "sha3_384", "sha3_512",
    "blake2b", "blake2s",
}  # fmt: skip
#: Functions that store a password well. SHA-256 before bcrypt is a known way to accept long
#: passwords, so it is not reported next to one of these.
SLOW_HASHES = frozenset(
    {"hashpw", "checkpw", "scrypt", "pbkdf2_hmac", "PasswordHasher", "Argon2id"}
)
#: Minimum that OWASP accepts for bcrypt, and far below what it asks for PBKDF2 (600,000).
BCRYPT_ROUNDS = 10
PBKDF2_ITERATIONS = 100_000


def check_call(node: ast.Call, name: str, owner: str, context: Context) -> None:
    for rule in _cookie_flags_off(node, name):
        if not context.in_non_production_file():
            context.report(rule, node)

    if name == "update" and isinstance(node.func, ast.Attribute):  # `h = md5()`, `h.update(...)`
        hashes = _values(node.func.value, context)
    else:
        hashes = [node]
    values = node.args[1:] if name == "new" else node.args
    if any(_mentions_password(value) for value in values):
        weak = any(_weak_hash(made, context) for made in hashes if isinstance(made, ast.Call))
        if weak and not context.has_name(PROTOCOL_NAME):
            context.report(PASSWORD_RULE, node)

    if name == "gensalt":
        few = _number(_argument(node, 0, "rounds"), context) < BCRYPT_ROUNDS
    elif name == "pbkdf2_hmac":
        few = _number(_argument(node, 3, "iterations"), context) < PBKDF2_ITERATIONS
    else:
        few = False
    if few and not context.in_non_production_file():
        context.report(PASSWORD_RULE, node)

    if name == "decode" and _is_jwt(node, context):
        if _unsigned(node, context) and not _checks_signatures(context):
            context.report(SIGNATURE_RULE, node)
        elif _option_off(node, "verify_exp", context):
            context.report(EXPIRY_RULE, node)
    elif name == "encode" and _is_jwt(node, context):
        if _names_none(_argument(node, 2, "algorithm")):
            context.report(SIGNATURE_RULE, node)
        elif _without_expiry(_argument(node, 0, "payload"), context):
            context.report(EXPIRY_RULE, node)


def check_assignment(node: ast.Assign, target: ast.expr, context: Context) -> None:
    """`SESSION_COOKIE_SECURE = False`, also in a config class or `app.config["..."]`."""
    if isinstance(target, ast.Subscript):
        key = target.slice
        setting = key.value if isinstance(key, ast.Constant) else None
    else:
        setting = name_of(target)
    rule = COOKIE_SETTINGS.get(setting) if isinstance(setting, str) else None
    if rule is not None and is_constant(node.value, False):
        if not context.in_non_production_file():
            context.report(rule, node)


def _cookie_flags_off(node: ast.Call, name: str) -> list:
    """The rules that a call breaks: `app.config.update(SESSION_COOKIE_SECURE=False)`, or
    `response.set_cookie("session", token, httponly=False)`."""
    if name == "update":
        return [
            COOKIE_SETTINGS[k.arg]
            for k in node.keywords
            if k.arg in COOKIE_SETTINGS and is_constant(k.value, False)
        ]
    if name != "set_cookie":
        return []
    cookie = _argument(node, 0, "key")
    if not (is_constant(cookie) and isinstance(cookie.value, str)):
        return []
    if not is_session_name(cookie.value):
        return []
    found = []
    secure = keyword_value(node, "secure")
    same_site = keyword_value(node, "samesite")
    none = is_constant(same_site) and str(same_site.value).casefold() == "none"
    if is_constant(secure, False) or (none and not is_on(secure)):
        found.append(SECURE_RULE)
    if is_constant(keyword_value(node, "httponly"), False):
        found.append(HTTPONLY_RULE)
    return found


def check_try(node: ast.Try, after: list[ast.stmt], context: Context) -> None:
    calls = [
        child
        for statement in node.body
        for child in ast.walk(statement)
        if isinstance(child, ast.Call) and is_security_check(name_of(child.func))
    ]
    if not calls or context.in_non_production_file():
        return
    # `verify(user)`, alone: it says no with an error. In `ok = verify(user)` the value decides.
    alone = any(
        isinstance(statement, ast.Expr)
        and any(
            call in (statement.value, getattr(statement.value, "value", None)) for call in calls
        )
        for statement in node.body
    )
    for handler in node.handlers:
        if any(
            isinstance(child, ast.Return) and is_constant(child.value, True)
            for statement in handler.body
            for child in ast.walk(statement)
        ) or (alone and _does_nothing(handler.body) and _goes_on([*node.orelse, *after])):
            context.report(FAILS_OPEN_RULE, handler)


def _does_nothing(body: list[ast.stmt]) -> bool:
    """`pass`, `...`, or only a message in the log."""
    return all(
        isinstance(statement, ast.Pass)
        or isinstance(statement, ast.Expr)
        and isinstance(statement.value, ast.Constant | ast.Call)
        and name_of(getattr(statement.value, "func", statement)) not in {"abort", "exit", "fail"}
        for statement in body
    )


def _goes_on(after: list[ast.stmt]) -> bool:
    if not after or isinstance(after[0], ast.Raise):
        return False
    return not (
        isinstance(after[0], ast.Return)
        and (after[0].value is None or is_constant(after[0].value) and not after[0].value.value)
    )


def _is_jwt(node: ast.Call, context: Context) -> bool:
    """`jwt.decode(...)`, or `decode(...)` imported from its module."""
    if isinstance(node.func, ast.Attribute):
        return name_of(node.func.value) == "jwt"
    return bool(context.modules & JWT_MODULES)


def _unsigned(node: ast.Call, context: Context) -> bool:
    return (
        is_constant(keyword_value(node, "verify"), False)
        or _option_off(node, "verify_signature", context)
        or _names_none(_argument(node, 2, "algorithms"))
    )


def _checks_signatures(context: Context) -> bool:
    """Some programs read a token first, to know which key checks it, and then check it."""
    return any(
        isinstance(node, ast.Call)
        and name_of(node.func) == "decode"
        and _is_jwt(node, context)
        and not _unsigned(node, context)
        for node in context.nodes
    )


def _option_off(node: ast.Call, option: str, context: Context) -> bool:
    """`options={"verify_signature": False}`, also through a variable."""
    options = keyword_value(node, "options")
    return any(
        is_constant(key, ...) and key.value == option and is_constant(value, False)
        for found in (_values(options, context) if options is not None else [])
        if isinstance(found, ast.Dict)
        for key, value in zip(found.keys, found.values, strict=True)
    )


def _names_none(node: ast.expr | None) -> bool:
    items = node.elts if isinstance(node, ast.List | ast.Tuple | ast.Set) else [node]
    return any(
        isinstance(item, ast.Constant)
        and isinstance(item.value, str)
        and item.value.casefold() == "none"
        for item in items
    )


def _without_expiry(payload: ast.expr | None, context: Context) -> bool:
    """The whole token is written in the code and the file never names "exp"."""
    values = _values(payload, context) if payload is not None else []
    return (
        bool(values)
        and all(isinstance(value, ast.Dict) and None not in value.keys for value in values)
        and not any(
            isinstance(node, ast.Constant)
            and node.value == "exp"
            or isinstance(node, ast.keyword)
            and node.arg == "exp"
            for node in context.nodes
        )
    )


def _weak_hash(node: ast.Call, context: Context) -> bool:
    """`hashlib.md5(...)`, `sha256(...)` imported from it, `hashlib.new("md5", ...)`."""
    name = name_of(node.func)
    if isinstance(node.func, ast.Attribute):
        if name_of(node.func.value) != "hashlib":
            return False
        if name == "new" and node.args and isinstance(node.args[0], ast.Constant):
            name = str(node.args[0].value).casefold().replace("-", "")
    elif "hashlib" not in context.modules:
        return False
    if name not in FAST_HASHES or is_constant(keyword_value(node, "usedforsecurity"), False):
        return False
    if name == "sha1" and context.mentions("pwned"):
        return False  # the service that looks for leaked passwords asks for SHA-1
    return name in OLD_HASHES or not SLOW_HASHES & context.called_names()


def _mentions_password(node: ast.AST) -> bool:
    """`password.encode()`, `salt + user.password`, `form["password"]`."""
    for child in ast.walk(node):
        if isinstance(child, ast.Name | ast.Attribute) and is_password_name(name_of(child)):
            return True
        if isinstance(child, ast.Subscript) and isinstance(child.slice, ast.Constant):
            if is_password_name(str(child.slice.value)):
                return True
    return False


def _values(node: ast.AST, context: Context) -> list[ast.expr]:
    return context.values_of(node.id) if isinstance(node, ast.Name) else [node]


def _argument(node: ast.Call, index: int, name: str) -> ast.expr | None:
    return node.args[index] if len(node.args) > index else keyword_value(node, name)


def _number(node: ast.expr | None, context: Context) -> float:
    """The number written in the code, also in a constant; infinity when it is not known."""
    numbers = [
        value.value
        for value in (_values(node, context) if node is not None else [])
        if isinstance(value, ast.Constant) and type(value.value) is int
    ]
    return max(numbers, default=float("inf"))


def check_compare(node: ast.Compare, context: Context) -> None:
    """`if request.headers["X-Signature"] != expected:`, where `expected` is an HMAC."""
    if len(node.ops) != 1 or not isinstance(node.ops[0], ast.Eq | ast.NotEq):
        return
    left, right = node.left, node.comparators[0]
    if is_constant(left) or is_constant(right) or context.in_non_production_file():
        return
    if _is_mac(left, context) or _is_mac(right, context):
        context.report(TIMING_RULE, node)
    elif _server_secret(left, context) and _from_client(right, context):
        context.report(TIMING_RULE, node)
    elif _server_secret(right, context) and _from_client(left, context):
        context.report(TIMING_RULE, node)


def _is_mac(node: ast.AST, context: Context, depth: int = 0) -> bool:
    """`hmac.new(key, body, sha256).hexdigest()`, `"sha256=" + hmac.digest(...).hex()`, or a
    name that holds one. A plain hash, such as the checksum of a file, is not a signature."""
    if isinstance(node, ast.Name):
        values = context.values_of(node.id) if depth < 3 else []
        return any(_is_mac(value, context, depth + 1) for value in values)
    return any(
        isinstance(child, ast.Call)
        and owner_of(child.func) == "hmac"
        and name_of(child.func) in {"new", "HMAC", "digest"}
        for child in ast.walk(node)
    )


def _server_secret(node: ast.AST, context: Context) -> bool:
    """`API_KEY`, `settings.WEBHOOK_SECRET`, `os.environ["API_TOKEN"]`. Passwords are stored
    as hashes and have their own rule."""
    name = name_of(node)
    if isinstance(node, ast.Subscript) and is_constant(node.slice):
        name = str(node.slice.value)
    elif isinstance(node, ast.Call) and name_of(node.func) in {"getenv", "get"} and node.args:
        name = str(node.args[0].value) if is_constant(node.args[0]) else ""
    if not name or not is_secret_name(name) or is_password_name(name):
        return False
    return not _from_client(node, context)


def _from_client(node: ast.AST, context: Context, depth: int = 0) -> bool:
    """A value of the request, its headers included: `request.headers.get("X-Api-Key")`,
    `request.META["HTTP_AUTHORIZATION"]`, or a name that holds one."""
    if context.from_request(node):
        return True
    if isinstance(node, ast.Name):
        values = context.values_of(node.id) if depth < 3 else []
        return any(_from_client(value, context, depth + 1) for value in values)
    names = name_chain(node)
    return "request" in names and bool({"headers", "META"} & set(names))


def check_module(node: ast.Module, context: Context) -> None:
    if not context.mentions("response_type") and not context.mentions("authorization_code"):
        return
    if context.in_non_production_file():
        return
    state = context.mentions("state") or any(
        isinstance(child, ast.keyword) and child.arg == "state" for child in context.nodes
    )
    exchanges = context.mentions("authorization_code")
    for child in context.nodes:
        text = _text(child)
        if AUTHORIZATION.search(text) and (CONSTANT_STATE.search(text) or not state):
            context.report(STATE_RULE, child)
        elif not state and isinstance(child, ast.Dict) and _starts_login(child):
            context.report(STATE_RULE, child)
        elif not state and exchanges and _reads_code(child):
            context.report(STATE_RULE, child)


def _text(node: ast.AST) -> str:
    """The text of a string; `{}` stands for each value of an f-string."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        return "".join(_text(part) or "{}" for part in node.values)
    return ""


def _starts_login(node: ast.Dict) -> bool:
    """`{"response_type": "code", "client_id": CLIENT_ID, ...}` for `urlencode`."""
    pairs = {
        key.value: value
        for key, value in zip(node.keys, node.values, strict=True)
        if is_constant(key) and isinstance(key.value, str)
    }
    return "client_id" in pairs and _text(pairs.get("response_type", ast.Constant(""))) in {
        "code",
        "token",
    }


def _reads_code(node: ast.AST) -> bool:
    """`request.args.get("code")`, `request.args["code"]`, `request.GET["code"]`."""
    if isinstance(node, ast.Call) and name_of(node.func) == "get" and node.args:
        key, source = node.args[0], node.func
    elif isinstance(node, ast.Subscript):
        key, source = node.slice, node.value
    else:
        return False
    return is_constant(key) and key.value == "code" and "request" in name_chain(source)


def check_definition(
    node: ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef, context: Context
) -> None:
    if not _is_socket(node) or context.in_non_production_file():
        return
    words = " ".join(_words(node))
    if not SOCKET_AUTH.search(words) and _http_checks_login(node, context):
        context.report(SOCKET_RULE, node)


def _is_socket(node: ast.AST) -> bool:
    """`@app.websocket("/ws")`, `@socketio.on("connect")`, `class Chat(AsyncWebsocketConsumer)`."""
    if isinstance(node, ast.ClassDef):
        return any(name_of(base) in CONSUMERS for base in node.bases)
    for decorator in node.decorator_list:
        if isinstance(decorator, ast.Call) and name_of(decorator.func) == "websocket":
            return True
        if isinstance(decorator, ast.Call) and name_of(decorator.func) == "on" and decorator.args:
            if is_constant(decorator.args[0]) and decorator.args[0].value == "connect":
                return True
    return False


def _words(node: ast.AST) -> list[str]:
    """The names and the texts of a function or a class, its parameters included."""
    words = []
    for child in ast.walk(node):
        if isinstance(child, ast.Name | ast.arg | ast.Attribute | ast.FunctionDef):
            words.append(getattr(child, "id", "") or getattr(child, "arg", "") or name_of(child))
            words.append(getattr(child, "name", ""))
        elif isinstance(child, ast.Constant) and isinstance(child.value, str):
            words.append(child.value)
    return words


def _http_checks_login(socket: ast.AST, context: Context) -> bool:
    """Other code of the file checks the login: `Depends(get_current_user)`, `@login_required`."""
    inside = {id(child) for child in ast.walk(socket)}
    return any(
        id(child) not in inside
        and isinstance(child, ast.Name | ast.Attribute)
        and SOCKET_AUTH.search(name_of(child))
        and not re.search(r"session|cookie|origin", name_of(child), re.IGNORECASE)
        for child in context.nodes
    )
