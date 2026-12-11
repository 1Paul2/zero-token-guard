"""Rules for passwords, sessions and permissions.

- ZTG-JS-011 A password stored with a fast hash (`createHash('md5').update(password)`, also
  SHA-256 and SHA-512), bcrypt with few rounds, or PBKDF2 with few iterations.
- ZTG-JS-012 A session token (JWT) of the request read without checking its signature
  (`jwt.decode` instead of `jwt.verify`), or accepted with the algorithm `none`.
- ZTG-JS-013 A session token that does not expire. Medium severity.
- ZTG-JS-018 A check of permissions that passes when it throws an error: the `catch` around
  `verifyToken(...)` is empty and the function goes on, or it calls `next()` or returns `true`.
- ZTG-JS-022 A session or token cookie that the scripts of the page can read: `httpOnly: false`
  in `res.cookie('session', ...)`, `cookies().set(...)` or the `cookie` options of
  express-session. CSRF cookies (`XSRF-TOKEN`) are meant to be read and are not reported.
- ZTG-JS-023 A session or token cookie sent without encryption: `secure: false`, or
  `sameSite: 'none'` without `secure: true`.
- ZTG-JS-024 A session token kept in `localStorage`, where any script of the page can read it.
  Medium severity.
- ZTG-JS-029 A signature or a secret compared with `===` or `!==`: an HMAC (`createHmac`), or a
  value of the request compared with a key of the server (`process.env.API_KEY`). The time of
  the answer tells how much was right.
- ZTG-JS-033 An OAuth login without `state`: an authorization URL written by hand
  (`response_type=code&client_id=...`), or a callback that exchanges the `code`, in a file that
  never sends nor checks a `state`; also a constant `state`. An attacker can then link their
  own account to the session of the victim. Libraries such as Passport and Auth.js do it.
- ZTG-JS-034 A WebSocket server (`ws`, Socket.IO) whose connection handler looks at no token,
  cookie, session or origin, in a file whose HTTP routes do check the login: the middleware of
  the routes does not apply to the socket. `verifyClient`, `io.use` and a check in the
  `upgrade` event count as a check.
- ZTG-JS-035 Socket.IO open to every site with credentials: `cors: { origin: "*", credentials:
  true }`. Its WebSocket transport does not use CORS, so browsers do not stop it. Medium
  severity.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from zero_token_guard.detectors.common.files import for_development
from zero_token_guard.detectors.common.names import (
    PROTOCOL_NAME,
    is_password_name,
    is_secret_name,
    is_security_check,
    is_session_name,
)
from zero_token_guard.detectors.common.views import Views, call_arguments, split_values
from zero_token_guard.detectors.javascript.imports import module_calls
from zero_token_guard.detectors.javascript.request import carries_input, input_names
from zero_token_guard.detectors.javascript.rule import js_rule
from zero_token_guard.detectors.javascript.values import CHAIN, enclosing_object, with_templates
from zero_token_guard.findings import Severity
from zero_token_guard.rules import Rule

PASSWORD_RULE = js_rule(
    "ZTG-JS-011",
    "Password stored with a fast hash",
    "CWE-916",
    "A04",
    "use a slow hash made for passwords: argon2, bcrypt (12 rounds) or crypto.scrypt",
    "Password_Storage_Cheat_Sheet",
)

SIGNATURE_RULE = js_rule(
    "ZTG-JS-012",
    "Session token accepted without checking its signature",
    "CWE-347",
    "A04",
    "check the signature with a fixed algorithm: jwt.verify(token, key, { algorithms: ['HS256'] })",
    "JSON_Web_Token_for_Java_Cheat_Sheet",
)
EXPIRY_RULE = js_rule(
    "ZTG-JS-013",
    "Session token that does not expire",
    "CWE-613",
    "A07",
    "sign with { expiresIn: '15m' }, and do not use ignoreExpiration",
    "Session_Management_Cheat_Sheet",
    Severity.MEDIUM,
)

HTTPONLY_RULE = js_rule(
    "ZTG-JS-022",
    "Session cookie that scripts can read",
    "CWE-1004",
    "A02",
    "keep httpOnly: true for session and token cookies",
    "Session_Management_Cheat_Sheet",
)
SECURE_RULE = js_rule(
    "ZTG-JS-023",
    "Cookie sent without encryption",
    "CWE-614",
    "A02",
    "set secure: true (it can depend on the environment: secure: process.env.NODE_ENV === "
    "'production')",
    "Session_Management_Cheat_Sheet",
)
STORAGE_RULE = js_rule(
    "ZTG-JS-024",
    "Session token kept in localStorage",
    "CWE-922",
    "A01",
    "keep the session in an httpOnly cookie, which scripts cannot read",
    "HTML5_Security_Cheat_Sheet",
    Severity.MEDIUM,
)

TIMING_RULE = js_rule(
    "ZTG-JS-029",
    "Signature or secret compared with ==",
    "CWE-208",
    "A04",
    "compare with crypto.timingSafeEqual(given, expected) after checking that the lengths match",
    "Authentication_Cheat_Sheet",
)

#: `===`, `!==`, `==` and `!=`, not `<=`, `>=` or `=>`.
EQUALITY = re.compile(r"(?<![=!<>])(?:===?|!==?)(?!=)")
MAC = re.compile(r"\bcreateHmac\s*\(|\bHmac(?:SHA|MD5)\w*\s*\(")
MAC_DECLARATION = re.compile(
    r"\b(?:const|let|var)\s+([\w$]+)\s*=[^;\n]*?(?:\bcreateHmac\s*\(|\bHmac(?:SHA|MD5)\w*\s*\()"
)
#: A value of the request, its headers included.
CLIENT = re.compile(
    r"(?<![\w$.])(?:req|request|ctx(?:\s*\.\s*request)?|event)\s*\.\s*"
    r"(?:headers|query|params|body|cookies|get\s*\(|header\s*\()"
)
SECRET_WORDS = re.compile(r"hmac|secret|token|key", re.IGNORECASE)
CONSTANT = re.compile(r"null|undefined|true|false|\d[\w.]*")
LAST_NAME = re.compile(r"""([\w$]+)['"`]?\]?$""")

STATE_RULE = js_rule(
    "ZTG-JS-033",
    "OAuth login without state",
    "CWE-352",
    "A01",
    "send a random state with the login, keep it in the session and compare it in the callback",
    "OAuth2_Cheat_Sheet",
)
#: The start of an OAuth login: `response_type=code` in a URL, or `response_type: 'code'`.
AUTHORIZATION = re.compile(r"""response_type(?:=|['"]?\s*:\s*['"])(?:code|token)\b""")
#: The state is sent or checked somewhere in the file.
STATE_USED = re.compile(
    r"""[?&]state=|['"`]state['"`]|\bstate\s*[:=]|\.\s*state\b|[{,]\s*state\s*[,}]"""
)
CONSTANT_STATE = re.compile(r"""[?&]state=(?!\$\{)[\w-]+(?=[&'"`]|$)""")
#: The callback reads the code that it exchanges for a token.
CODE_READ = re.compile(
    r"""\b(?:req|request|ctx)\s*\.\s*query\s*\.\s*code\b"""
    r"""|\{[^{}]*\bcode\b[^{}]*\}\s*=\s*(?:req|request|ctx)\s*\.\s*query\b"""
    r"""|searchParams\s*\.\s*get\s*\(\s*['"]code['"]"""
)

SOCKET_RULE = js_rule(
    "ZTG-JS-034",
    "WebSocket without login",
    "CWE-306",
    "A07",
    "check the token or the session cookie of the request when the socket connects",
    "WebSocket_Security_Cheat_Sheet",
)
SOCKET_ORIGIN_RULE = js_rule(
    "ZTG-JS-035",
    "Socket.IO open to every site with credentials",
    "CWE-1385",
    "A07",
    "list the sites that may connect: cors: { origin: ['https://app.example.com'] }",
    "WebSocket_Security_Cheat_Sheet",
    Severity.MEDIUM,
)
WS_SERVER = re.compile(
    r"\bnew\s+(?:WebSocketServer|WebSocket\s*\.\s*Server|ws\s*\.\s*Server|Server)\s*\("
    r"|\brequire\s*\(\s*['\"]socket\.io['\"]\s*\)\s*\(|\bsocket[Ii]o\s*\("
)
WS_LIBRARY = re.compile(r"""socket\.io|['"]ws['"]|WebSocketServer""")
CONNECTION = re.compile(r"""\.\s*on\s*\(\s*['"]connection['"]\s*,""")
#: A check before the connection: `verifyClient`, Socket.IO middleware, the `upgrade` event.
SERVER_CHECK = re.compile(
    r"""\bverifyClient\b|\ballowRequest\b|\bio\s*\.\s*use\s*\(|\.\s*use\s*\(\s*(?:async\s*)?\(?\s*socket\b"""
    r"""|\.\s*on\s*\(\s*['"]upgrade['"]|\bhandleUpgrade\b"""
)
SOCKET_AUTH = re.compile(
    r"token|cookie|session|auth|jwt|verify|passport|credential|origin|login|api_?key"
    r"|\buser\w*\s*\(|\.\s*user\b",
    re.IGNORECASE,
)
#: The HTTP routes of the file check the login.
HTTP_AUTH = re.compile(
    r"verifyToken|requireAuth|isAuthenticated|ensureAuth|authenticate\w*\s*\(|passport\s*\."
    r"|jwt\s*\.\s*verify|express-session|expressjwt|checkJwt|withAuth|\bauth\w*\s*[,)]",
    re.IGNORECASE,
)
#: `origin: true` is ZTG-JS-021. `'*'` with credentials is refused by browsers for HTTP, but the
#: WebSocket transport of Socket.IO does not use CORS.
OPEN_SOCKET_CORS = re.compile(
    r"""\bcors\s*:\s*\{[^{}]*\borigin\s*:\s*['"]\*['"][^{}]*\bcredentials\s*:\s*true"""
    r"""|\bcors\s*:\s*\{[^{}]*\bcredentials\s*:\s*true[^{}]*\borigin\s*:\s*['"]\*['"]"""
)

FAILS_OPEN_RULE = js_rule(
    "ZTG-JS-018",
    "Security check that passes when it fails",
    "CWE-636",
    "A10",
    "deny the access in the catch: answer 401 or 403, return false, or throw the error again",
    "Authorization_Cheat_Sheet",
)

TRY = re.compile(r"\btry\s*\{")
CATCH = re.compile(r"\s*\}\s*catch\s*(?:\([^)]*\)\s*)?\{")
CALLED = re.compile(r"([\w$]+)\s*\(")
CALL = re.compile(r"(?P<before>[^;{}]*?)(?<![\w$])(?P<name>[\w$]+)\s*\(")
#: `verify(user);` alone: it says no with an error. In `ok = verify(user)` the value decides.
ALONE = re.compile(r"\s*(?:await\s+)?(?:[\w$]+\s*\.\s*)*")
PASSES = re.compile(r"\breturn\s+true\b|(?<![\w$.])next\s*\(\s*\)")
LOG_LINE = re.compile(r"\s*(?:console|[\w$]*[lL]og(?:ger)?)\s*\.\s*\w+\s*\([^;]*\)\s*;?\s*")
DENIES = re.compile(r"\s*(?:\}|throw\b|return\s*(?:;|\n|false\b|null\b))")
#: Where a session token arrives.
TOKEN_INPUT = re.compile(
    r"(?<![\w$.])(?:(?:req|request|ctx)\s*\.\s*(?:headers?|cookies|query|body|get)\b"
    r"|(?:cookies|headers)\s*\(\s*\))"
)
NONE_ALGORITHM = re.compile(r"""\balgorithms?\s*:\s*(?:\[[^\]]*)?['"`]none['"`]""", re.IGNORECASE)
IGNORED_EXPIRY = re.compile(r"\bignoreExpiration\s*:\s*true\b")
HAS_EXPIRY = re.compile(r"\bexpiresIn\b|\bexp\b|\bsetExpirationTime\b")
FAST_HASH = r"(?:md5|sha-?1|sha-?(?:224|256|384|512))"
ANY_HASH = re.compile(FAST_HASH, re.IGNORECASE)
#: `crypto.createHash('md5').update(`
NODE_HASH = re.compile(
    rf"""\bcreateHash\s*\(\s*['"`](?P<hash>{FAST_HASH})['"`]\s*\)\s*\.\s*update\s*\(""",
    re.IGNORECASE,
)
#: `const hash = crypto.createHash('md5')`, and later `hash.update(password)`.
HASH_VARIABLE = re.compile(
    r"\b(?:const|let|var)\s+(?P<name>[\w$]+)\s*=\s*(?:[\w$]+\s*\.\s*)?createHash"
    rf"""\s*\(\s*['"`](?P<hash>{FAST_HASH})['"`]\s*\)\s*(?:;|\n)""",
    re.IGNORECASE,
)
#: `md5(password)`, `CryptoJS.SHA256(password)`; not `function md5(password) {`.
HASH_FUNCTION = re.compile(
    rf"(?<![\w$.])(?<!function )(?:CryptoJS\s*\.\s*)?(?P<hash>{FAST_HASH})\s*\(", re.IGNORECASE
)
#: `crypto.subtle.digest('SHA-256', new TextEncoder().encode(password))`
WEB_HASH = re.compile(
    rf"""\bsubtle\s*\.\s*digest\s*\(\s*['"`](?P<hash>{FAST_HASH})['"`]\s*,""", re.IGNORECASE
)
#: Libraries that store a password well. SHA-256 before bcrypt is a known way to accept long
#: passwords, so it is not reported next to one of these.
SLOW_HASH = re.compile(r"\b(?:bcrypt\w*|argon2\w*|scrypt(?:Sync)?|pbkdf2(?:Sync)?)\b")
OLD_HASH = re.compile(r"md5|sha-?1$", re.IGNORECASE)
#: Calls with a cost, where it is among the arguments, and the minimum accepted.
#: `res.cookie(`, `ctx.cookies.set(`, `cookies().set(`, `setCookie(` (Hono).
COOKIE_CALL = re.compile(
    r"(?:\.\s*cookie|(?<![\w$.])setCookie|\bcookies(?:\s*\(\s*\))?\s*\.\s*set)\s*\("
)
#: The `cookie` options of express-session: `session({ cookie: { ... } })`.
SESSION_COOKIE = re.compile(r"\bcookie\s*:\s*\{")
HTTPONLY_OFF = re.compile(r"\bhttpOnly\s*:\s*false\b")
SECURE_OFF = re.compile(r"\bsecure\s*:\s*false\b")
SECURE_ON = re.compile(r"\bsecure\s*:\s*true\b")
SAME_SITE_NONE = re.compile(r"""\bsameSite\s*:\s*['"`]none['"`]""", re.IGNORECASE)
#: `localStorage.setItem('token', ...)`, `localStorage.token = ...`, `localStorage['jwt'] = ...`.
STORAGE_SET = re.compile(r"\blocalStorage\s*\.\s*setItem\s*\(")
STORAGE_ASSIGN = re.compile(
    r"""\blocalStorage\s*(?:\.\s*([\w$]+)|\[\s*['"`]([^'"`]+)['"`]\s*\])\s*=(?!=)"""
)

COSTS = (
    (re.compile(r"\bbcrypt(?:js)?\s*\.\s*(?:hash|hashSync)\s*\("), 1, 10),
    (re.compile(r"\bbcrypt(?:js)?\s*\.\s*(?:genSalt|genSaltSync)\s*\("), 0, 10),
    (re.compile(r"(?<![\w$])pbkdf2(?:Sync)?\s*\("), 2, 100_000),
)


def find(views: Views) -> Iterator[tuple[Rule, int]]:
    yield from _fast_hashes(views)
    yield from _cookies(views)
    yield from _session_tokens(views)
    if not for_development(views.path):
        yield from _failed_checks(views)
        yield from _timing_comparisons(views)
        if WS_LIBRARY.search(views.text):
            yield from _sockets(views)
        if "response_type" in views.text or "authorization_code" in views.text:
            yield from _oauth_without_state(views)
    if re.search(r"bcrypt|pbkdf2", views.code) and not for_development(views.path):
        for pattern, index, minimum in COSTS:
            for match in pattern.finditer(views.code):
                span = call_arguments(views, match.end())
                arguments = split_values(views, *span) if span else []
                if len(arguments) > index:
                    cost = _number(views, views.code[slice(*arguments[index])].strip())
                    if cost is not None and cost < minimum:
                        yield PASSWORD_RULE, match.start()


def _session_tokens(views: Views) -> Iterator[tuple[Rule, int]]:
    reads = [
        *module_calls(views, "jsonwebtoken", frozenset({"decode"})),
        *module_calls(views, "jose", frozenset({"decodeJwt"})),
    ]
    checks = module_calls(views, "jsonwebtoken", frozenset({"verify"}))
    checks += module_calls(views, "jose", frozenset({"jwtVerify"}))
    signs = module_calls(views, "jsonwebtoken", frozenset({"sign"}))
    if reads and not checks:  # some programs read a token to know which key checks it
        names = input_names(views, TOKEN_INPUT)
        for call in reads:
            span = call_arguments(views, call.end())
            if span and carries_input(views.code[slice(*span)], names, source=TOKEN_INPUT):
                yield SIGNATURE_RULE, call.start()
    for call in [*checks, *signs]:
        span = call_arguments(views, call.end())
        if span is None:
            continue
        if NONE_ALGORITHM.search(views.text, *span):
            yield SIGNATURE_RULE, call.start()
        elif IGNORED_EXPIRY.search(views.code, *span):
            yield EXPIRY_RULE, call.start()
        elif call in signs and not HAS_EXPIRY.search(views.code):
            # Options in a variable may have an expiry that is written in another file.
            options = split_values(views, *span)[2:]
            if all(views.code.startswith("{", start) for start, _ in options):
                yield EXPIRY_RULE, call.start()


def _failed_checks(views: Views) -> Iterator[tuple[Rule, int]]:
    if not any(map(is_security_check, set(CALLED.findall(views.code)))):
        return
    for match in TRY.finditer(views.code):
        tried = call_arguments(views, match.end())
        caught = CATCH.match(views.code, tried[1]) if tried else None
        handled = call_arguments(views, caught.end()) if caught else None
        if tried is None or handled is None:
            continue
        calls = [
            call for call in CALL.finditer(views.code, *tried) if is_security_check(call["name"])
        ]
        if not calls:
            continue
        handler = views.code[slice(*handled)]
        # `req.user = null; next()` is a page that also works without a session.
        passes = PASSES.search(handler) and not re.search(r"[\w$\]]\s*=(?![=>])", handler)
        ignored = not handler.strip() or LOG_LINE.fullmatch(handler)
        alone = any(ALONE.fullmatch(call["before"]) for call in calls)
        if passes or (ignored and alone and not DENIES.match(views.code, handled[1] + 1)):
            yield FAILS_OPEN_RULE, tried[1] + views.code[tried[1] :].index("catch")


def _fast_hashes(views: Views) -> Iterator[tuple[Rule, int]]:
    if not ANY_HASH.search(views.text) or PROTOCOL_NAME.search(views.code):
        return
    found = [
        *NODE_HASH.finditer(views.text),
        *WEB_HASH.finditer(views.text),
        *HASH_FUNCTION.finditer(views.code),
    ]
    calls = [(match.group("hash"), match) for match in found]
    for variable in HASH_VARIABLE.finditer(views.text):
        update = re.compile(rf"(?<![\w$.]){re.escape(variable.group('name'))}\s*\.\s*update\s*\(")
        calls += [(variable.group("hash"), m) for m in update.finditer(views.code, variable.end())]
    for name, match in calls:
        span = call_arguments(views, match.end())
        if span is None or not _mentions_password(with_templates(views, *span)):
            continue
        if OLD_HASH.match(name):
            # The service that looks for leaked passwords asks for SHA-1.
            accepted = "1" in name and "pwned" in views.text.casefold()
        else:
            accepted = SLOW_HASH.search(views.code)
        if not accepted:
            yield PASSWORD_RULE, match.start()


def _mentions_password(code: str) -> bool:
    """`password`, `req.body.password`, `salt + user.pwd`; not `hashPassword(...)`."""
    for match in CHAIN.finditer(code):
        after = code[match.end() :].lstrip()
        names = re.split(r"\s*\??\.\s*", match.group(0))
        if after.startswith("("):
            names = names[:-1]  # the last one is a function: `password.trim()`
        if names and is_password_name(names[-1]):
            return True
    return False


def _number(views: Views, code: str) -> int | None:
    """A number written in the code, or a constant that keeps one: `const ROUNDS = 5`."""
    if re.fullmatch(r"[A-Za-z_$][\w$]*", code):
        declared = re.search(rf"\bconst\s+{re.escape(code)}\s*=\s*([\d_]+)\s*(?:;|\n)", views.code)
        code = declared.group(1) if declared else ""
    return int(code.replace("_", "")) if re.fullmatch(r"\d[\d_]*", code) else None


def _cookies(views: Views) -> Iterator[tuple[Rule, int]]:
    code, text = views.code, views.text
    if for_development(views.path):
        return
    if "ookie" in code:
        for match in COOKIE_CALL.finditer(code):
            span = call_arguments(views, match.end())
            arguments = split_values(views, *span) if span else []
            if "setCookie" in match.group(0):  # Hono: `setCookie(c, 'session', token, {...})`
                arguments = arguments[1:]
            if len(arguments) > 1 and is_session_name(_name(text[slice(*arguments[0])])):
                options = text[arguments[1][1] : span[1]]
                yield from ((rule, match.start()) for rule in _flags_off(options))
        if "session" in code.casefold():
            for match in SESSION_COOKIE.finditer(code):
                span = enclosing_object(code, match.end())
                if span is not None:
                    options = text[span[0] : span[1]]
                    yield from ((rule, match.start()) for rule in _flags_off(options))
    if "localStorage" in code:
        for match in STORAGE_SET.finditer(code):
            span = call_arguments(views, match.end())
            arguments = split_values(views, *span) if span else []
            if arguments and is_session_name(_name(text[slice(*arguments[0])])):
                yield STORAGE_RULE, match.start()
        for match in STORAGE_ASSIGN.finditer(text):
            if is_session_name(match.group(1) or match.group(2)):
                yield STORAGE_RULE, match.start()


def _flags_off(options: str) -> list[Rule]:
    found = []
    if HTTPONLY_OFF.search(options):
        found.append(HTTPONLY_RULE)
    secure_on = SECURE_ON.search(options)
    if SECURE_OFF.search(options) or (SAME_SITE_NONE.search(options) and not secure_on):
        found.append(SECURE_RULE)
    return found


def _name(value: str) -> str:
    """`'session'` -> "session", `TOKEN_KEY` -> "TOKEN_KEY"; "" for anything else."""
    value = value.strip()
    if re.fullmatch(r"""(['"`])[^'"`$]*\1""", value):
        return value[1:-1]
    return value if re.fullmatch(r"[\w$.]+", value) else ""


def _timing_comparisons(views: Views) -> Iterator[tuple[Rule, int]]:
    """`if (req.headers['x-signature'] !== expected)`, where `expected` is an HMAC."""
    if not SECRET_WORDS.search(views.code):
        return
    macs = {match.group(1) for match in MAC_DECLARATION.finditer(views.code)}
    for match in EQUALITY.finditer(views.code):
        left = views.text[slice(*_operand(views.code, match.start(), -1))]
        right = views.text[slice(*_operand(views.code, match.end(), 1))]
        if not left or not right or CONSTANT.fullmatch(left) or CONSTANT.fullmatch(right):
            continue
        if _is_mac(left, macs) or _is_mac(right, macs):
            yield TIMING_RULE, match.start()
        elif _server_secret(views, left) and _from_client(views, right):
            yield TIMING_RULE, match.start()
        elif _server_secret(views, right) and _from_client(views, left):
            yield TIMING_RULE, match.start()


def _operand(code: str, start: int, step: int) -> tuple[int, int]:
    """The span of the value next to an operator: a member chain with its calls and indexes.
    `step` is -1 for the value on the left, 1 for the one on the right."""
    i = start
    while 0 < i < len(code) and code[i if step > 0 else i - 1] in " \t":
        i += step
    edge, depth = i, 0
    opening, closing = ("([", ")]") if step > 0 else (")]", "([")
    while 0 < i < len(code) if step < 0 else i < len(code):
        char = code[i if step > 0 else i - 1]
        if char == "\n":
            break
        if char in opening:
            depth += 1
        elif char in closing:
            if depth == 0:
                break
            depth -= 1
        elif depth == 0 and not (char.isalnum() or char in "_$.?"):
            break
        i += step
    return (edge, i) if step > 0 else (i, edge)


def _is_mac(value: str, macs: set[str]) -> bool:
    return value in macs or bool(MAC.search(value))


def _server_secret(views: Views, value: str) -> bool:
    """`process.env.API_KEY`, `config.webhookSecret`, `API_TOKEN`. Passwords are stored as
    hashes and have their own rule."""
    name = LAST_NAME.search(value)
    if name is None or not is_secret_name(name.group(1)) or is_password_name(name.group(1)):
        return False
    return not _from_client(views, value)


def _from_client(views: Views, value: str) -> bool:
    if CLIENT.search(value):
        return True
    first = re.match(r"[\w$]+", value)
    return first is not None and first.group() in input_names(views, CLIENT)


def _oauth_without_state(views: Views) -> Iterator[tuple[Rule, int]]:
    state = STATE_USED.search(views.text)
    for match in AUTHORIZATION.finditer(views.text):
        token = next((t for t in views.tokens if t.start <= match.start() < t.end), None)
        url = views.text[token.start : token.end] if token is not None else ""
        if CONSTANT_STATE.search(url) or not state and "client_id" in views.text:
            yield STATE_RULE, match.start()
    if not state and "authorization_code" in views.text:
        for match in CODE_READ.finditer(views.code):
            yield STATE_RULE, match.start()


def _sockets(views: Views) -> Iterator[tuple[Rule, int]]:
    if "socket.io" in views.text:
        for match in OPEN_SOCKET_CORS.finditer(views.text):
            yield SOCKET_ORIGIN_RULE, match.start()
    server = WS_SERVER.search(views.code)
    if server is None or SERVER_CHECK.search(views.text) or not HTTP_AUTH.search(views.text):
        return
    for match in CONNECTION.finditer(views.text):
        if views.code[match.start()].isspace():
            continue  # inside a string
        span = call_arguments(views, match.start() + match.group().index("(") + 1)
        if span is not None and not SOCKET_AUTH.search(views.text, *span):
            yield SOCKET_RULE, match.start()
