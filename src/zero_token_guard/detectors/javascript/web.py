"""Rules for web applications: what they show, what they open and what they fetch.

- ZTG-JS-002 HTML built from variables: `innerHTML`/`outerHTML`/`srcdoc` assignments,
  `insertAdjacentHTML`, `document.write`, React `dangerouslySetInnerHTML`, jQuery `html()` and
  the jQuery calls that read HTML (`append`...), and an HTML answer with request data
  (``res.send(`<h1>${req.query.name}</h1>`)``). Values passed through a sanitizer
  (`DOMPurify.sanitize(...)`, `escapeHtml(...)`) are not reported.
- ZTG-JS-008 A file sent, read, written or deleted at a path taken from the request
  (`res.sendFile(req.query.file)`, `fs.readFile(path.join(dir, req.params.name))`), also
  through the variables declared from it (`follow.py`). `{ root: folder }`, `path.basename`,
  `startsWith(folder)` and a list of allowed names count as checks.
- ZTG-JS-009 A URL taken from the request fetched by the server (`fetch`, `axios`, `got`,
  `http.get`), unless the scheme and host are written in the code.
- ZTG-JS-010 A link to an address that a user wrote (`<a href={user.website}>`), where
  `javascript:...` runs code. Medium severity: React 19 and later block it.
- ZTG-JS-015 A file of an archive written at the path that the archive says
  (`path.join(folder, entry.entryName)`), which can be `../../.bashrc`.
- ZTG-JS-021 CORS open to every site with credentials: `cors({ origin: true, credentials: true })`
  (also a regex or a function that accepts every site, and `@koa/cors` without `origin`), or the
  `Origin` of the request sent back in `Access-Control-Allow-Origin` with credentials and
  without a check. `origin: '*'` is not reported: browsers refuse it with credentials.
- ZTG-JS-036 A `message` listener on `window` that uses `event.data` and never reads
  `event.origin` or `event.source`: any page that opens this one or puts it in a frame gives
  the orders. Workers, `MessageChannel`, `BroadcastChannel` and sockets are not open to other
  sites and are not reported.
- ZTG-JS-037 `postMessage(data, "*")` with a token, a session or a password in the data: it goes
  to whatever page is there. With other data, ZTG-JS-038 of medium severity.
- ZTG-JS-042 A rate limit (`rateLimit(...)`, `slowDown(...)`) kept in a name that the file never
  uses nor exports: it looks like protection in a review, and it protects nothing.
- ZTG-JS-043 The same for `helmet()`, a CSRF middleware, `passport.authenticate(...)` or a login
  middleware `(req, res, next)` such as `requireAuth`.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from zero_token_guard.detectors.common.files import for_development
from zero_token_guard.detectors.common.names import (
    is_secret_name,
    is_security_check,
    is_session_name,
)
from zero_token_guard.detectors.common.views import (
    Views,
    argument_after_comma,
    call_arguments,
    first_argument_end,
    skip_space,
    split_values,
)
from zero_token_guard.detectors.javascript.checks import guarded_values
from zero_token_guard.detectors.javascript.follow import OWN_SITE, names_at
from zero_token_guard.detectors.javascript.imports import module_calls
from zero_token_guard.detectors.javascript.leaks import RESPONSE_CALL
from zero_token_guard.detectors.javascript.request import (
    FIXED_HOST,
    PATH_CHECK,
    carries_input,
    checked_values,
    host_is_fixed,
    input_names,
)
from zero_token_guard.detectors.javascript.rule import js_rule
from zero_token_guard.detectors.javascript.values import (
    built_string,
    enclosing_object,
    is_constant_value,
    top_level_code,
    with_templates,
)
from zero_token_guard.findings import Severity
from zero_token_guard.rules import Rule

XSS_RULE = js_rule(
    "ZTG-JS-002",
    "Cross-site scripting (HTML from variables)",
    "CWE-79",
    "A05",
    "set textContent instead, or sanitize with DOMPurify.sanitize() before inserting HTML",
    "DOM_based_XSS_Prevention_Cheat_Sheet",
)
PATH_RULE = js_rule(
    "ZTG-JS-008",
    "Path traversal",
    "CWE-22",
    "A01",
    "serve files from a fixed folder with res.sendFile(name, { root: folder }), or keep only "
    "path.basename(name)",
    "Input_Validation_Cheat_Sheet",
)
SSRF_RULE = js_rule(
    "ZTG-JS-009",
    "Server-side request forgery",
    "CWE-918",
    "A01",
    "never fetch a URL taken from the request; keep a fixed base URL or check the host "
    "against a list of allowed hosts",
    "Server_Side_Request_Forgery_Prevention_Cheat_Sheet",
)

LINK_RULE = js_rule(
    "ZTG-JS-010",
    "Link to an address written by a user",
    "CWE-79",
    "A05",
    "accept only http: and https: addresses, e.g. check new URL(value).protocol first",
    "Cross_Site_Scripting_Prevention_Cheat_Sheet",
    Severity.MEDIUM,
)

ARCHIVE_RULE = js_rule(
    "ZTG-JS-015",
    "Archive extracted without checking its paths",
    "CWE-22",
    "A01",
    "resolve the path and check that it starts with the folder and path.sep before writing",
    "Input_Validation_Cheat_Sheet",
)

HTML_ASSIGN = re.compile(r"\.(?:innerHTML|outerHTML|srcdoc)\s*\+?=(?!=)")
HTML_CALL = re.compile(r"(?:\bdocument\s*\.\s*write(?:ln)?|\.insertAdjacentHTML)\s*\(")
DANGEROUS_HTML = re.compile(r"dangerouslySetInnerHTML\s*=\s*\{\s*\{\s*__html\s*:")
SANITIZED = re.compile(
    r"^\s*(?:[\w$.]*\.)?(?:sanitize\w*|escape\w*|he\.encode)\s*\(|^\s*DOMPurify\b", re.IGNORECASE
)
#: jQuery calls that read their text as HTML, on `$(...)`, `jQuery(...)` or a variable named
#: like `$box`, after any other calls: `$('#a').empty().html(`.
JQUERY_CALL = re.compile(
    r"(?<![\w$.])(?:(?:\$|jQuery)\s*\([^()]*\)|\$[\w$]+)(?:\s*\.\s*\w+\s*\([^()]*\))*"
    r"\s*\.\s*(?P<name>html|append|prepend|before|after|replaceWith)\s*\("
)
#: A function that gives the HTML, or the HTML of another element.
NOT_A_VALUE = re.compile(r"^\s*(?:\)|(?:async\s+)?function\b|\([^()]*\)\s*=>|[\w$]+\s*=>)")
HTML_TAG = re.compile(r"<[a-zA-Z!/]")
#: `<a href={user.website}>`: a field with an address that a person wrote.
LINK = re.compile(
    r"\bhref\s*=\s*\{\s*(?:[\w$]+\s*\??\.\s*)+(?:website|homepage|webpage|personal(?:Url|Site))"
    r"\s*\}",
    re.IGNORECASE,
)
#: Express and `fs` functions that send, read, write or delete the file at the path they get.
FILE_CALL = re.compile(
    r"(?<![\w$.])(?:(?:res|response)\s*\.\s*(?:sendFile|download)"
    r"|(?:fs|fsp|fsPromises)(?:\s*\.\s*promises)?\s*\.\s*(?:readFile|readFileSync|createReadStream"
    r"|writeFile|writeFileSync|createWriteStream|appendFile|appendFileSync|unlink|unlinkSync"
    r"|rm|rmSync|readdir|readdirSync))\s*\("
)
#: The same functions imported by their name: `import { readFile } from "node:fs/promises"`.
FILE_FUNCTIONS = frozenset(
    {
        "readFile", "readFileSync", "createReadStream", "writeFile", "writeFileSync",
        "createWriteStream", "appendFile", "appendFileSync", "unlink", "unlinkSync", "rm",
        "rmSync", "readdir", "readdirSync",
    }
)  # fmt: skip
#: `{ root: folder }`: Express then refuses paths that leave the folder.
ROOT_OPTION = re.compile(r"\broot\s*:")
#: A file that reads archives, and the name of each entry.
ARCHIVE = re.compile(
    r"""['"](?:adm-zip|unzipper|yauzl|yauzl-promise|tar|tar-stream|tar-fs|jszip|node-stream-zip)['"]"""
    r"""|\.\s*getEntries\s*\("""
)
ENTRY_NAME = re.compile(
    r"(?<![\w$.])(?:[a-z]*[eE]ntry|header|file|item|e)\s*\.\s*(?:entryName|fileName|path|name)\b"
)
#: HTTP clients that fetch the URL in their first argument.
FETCH_CALL = re.compile(
    r"(?<![\w$.])(?:fetch|axios(?:\s*\.\s*(?:get|post|put|patch|delete|head|request))?"
    r"|got(?:\s*\.\s*(?:get|post|put|patch|delete|head))?|https?\s*\.\s*(?:get|request))\s*\("
)


#: The address in the options of a request: `{ url: target }` or `{ url }`.
URL_FIELD = re.compile(r"(?<![\w$.])(?:url|uri)\b(?:\s*:(?!:)|(?=\s*[,}]))")


# Correccion - Poll: se agregan jQuery, srcdoc, las respuestas con HTML y los enlaces
CORS_RULE = js_rule(
    "ZTG-JS-021",
    "CORS open to every site, with credentials",
    "CWE-942",
    "A02",
    "list the sites that may call the API: cors({ origin: ['https://app.example.com'], "
    "credentials: true })",
    "HTML5_Security_Cheat_Sheet",
)

#: `credentials: true` in the options of `cors(...)`, `enableCors(...)` or Socket.IO.
CREDENTIALS_ON = re.compile(r"\bcredentials\s*:\s*true\b")
#: An origin option that accepts every site: `true`, `/.*/`, or a function that always says yes
#: (`(origin, callback) => callback(null, true)`).
OPEN_ORIGIN = re.compile(
    r"\borigin\s*:\s*(?:true\b|/\^?\.[*+]\$?/"
    r"|(?:async\s+)?(?:function\s*[\w$]*\s*)?\([^()]*\)\s*(?:=>)?\s*\{?\s*(?:return\s+)?"
    r"[\w$]+\s*\(\s*null\s*,\s*true\s*\))"
)
ORIGIN_OPTION = re.compile(r"\borigin\s*:")
#: The header name, then the value that follows it: `setHeader('...', value)` or `{ '...': value }`.
ALLOW_ORIGIN = re.compile(r"""['"`]access-control-allow-origin['"`]\s*[,:]\s*""", re.IGNORECASE)
ALLOW_CREDENTIALS = re.compile(
    r"""['"`]access-control-allow-credentials['"`]\s*[,:]\s*['"`]?true""", re.IGNORECASE
)
#: `req.headers.origin`, `req.get('origin')`, `request.headers.get('origin')`, `ctx.get('Origin')`.
ORIGIN_READ = (
    r"""(?:req|request|ctx|c)(?:\s*\.\s*(?:request|req))?\s*\.\s*(?:headers?\s*"""
    r"""(?:\.\s*origin\b|\[\s*['"`]origin['"`]\s*\]|\.\s*get\s*\(\s*['"`]origin['"`]\s*\))"""
    r"""|(?:get|header)\s*\(\s*['"`]origin['"`]\s*\))"""
)
ORIGIN_VALUE = re.compile(ORIGIN_READ, re.IGNORECASE)
ORIGIN_VARIABLE = re.compile(
    rf"\b(?:const|let|var)\s+(?:([\w$]+)\s*=\s*{ORIGIN_READ}"
    r"|\{\s*origin\s*\}\s*=\s*(?:req|request)\s*\.\s*headers\b)",
    re.IGNORECASE,
)
#: The origin is compared with something: a list of sites, a regex or a fixed name.
ORIGIN_CHECK = re.compile(
    r"(?:includes|has|indexOf|test|match|startsWith|endsWith)\s*\([^()]*origin"
    r"|origin[\w$.'\"\]\[]*\s*[!=]==?",
    re.IGNORECASE,
)


MESSAGE_RULE = js_rule(
    "ZTG-JS-036",
    "Message from any site accepted",
    "CWE-346",
    "A07",
    "check event.origin against the sites that may send orders before using event.data",
    "HTML5_Security_Cheat_Sheet",
)
SECRET_MESSAGE_RULE = js_rule(
    "ZTG-JS-037",
    "Secret sent with postMessage to any site",
    "CWE-346",
    "A07",
    "name the site that may receive it: postMessage(data, 'https://app.example.com')",
    "HTML5_Security_Cheat_Sheet",
)
ANY_SITE_MESSAGE_RULE = js_rule(
    "ZTG-JS-038",
    "Message sent with postMessage to any site",
    "CWE-346",
    "A07",
    "name the site that may receive it: postMessage(data, 'https://app.example.com')",
    "HTML5_Security_Cheat_Sheet",
    Severity.MEDIUM,
)
#: `window.addEventListener("message", ...)` and `window.onmessage = ...`.
WINDOW_MESSAGE = re.compile(
    r"""\b(?:window|globalThis)\s*\.\s*(?:addEventListener\s*\(\s*['"]message['"]\s*,"""
    r"""|onmessage\s*=(?!=))"""
)
SENDER_CHECK = re.compile(r"\borigin\b|\bsource\b")
POST_MESSAGE = re.compile(r"(?P<receiver>[\w$]+)\s*\.\s*postMessage\s*\(")
#: A window that posts to itself (a timer, as in the `setImmediate` of axios) reaches no other site.
OWN_WINDOW = frozenset({"window", "self", "globalThis", "_global", "global", "root"})
ANY_SITE = re.compile(r"""\s*(['"`])\*\1\s*""")


UNUSED_LIMIT_RULE = js_rule(
    "ZTG-JS-042",
    "Rate limit defined but never used",
    "CWE-770",
    "A06",
    "pass the limiter to the routes that it protects: app.post('/login', loginLimiter, login)",
    "Denial_of_Service_Cheat_Sheet",
)
UNUSED_PROTECTION_RULE = js_rule(
    "ZTG-JS-043",
    "Protection defined but never used",
    "CWE-693",
    "A06",
    "pass the middleware to app.use() or to the routes that it must protect",
    "HTTP_Headers_Cheat_Sheet",
)
DECLARED = (
    r"(?<![\w$.])(?P<export>export\s+)?(?:const|let|var)\s+(?P<name>[\w$]+)\s*=\s*(?:await\s+)?"
)
LIMITER = re.compile(
    DECLARED + r"(?:rateLimit|slowDown|RateLimit|expressRateLimit|rateLimiter)\s*\("
)
PROTECTION = re.compile(
    DECLARED
    + r"(?:helmet|csrf|csurf|lusca\s*\.\s*csrf|csrfSync|doubleCsrf|passport\s*\.\s*authenticate"
    r"|expressjwt|expressJwt)\s*\("
)
#: `function requireAuth(req, res, next) {` and `const requireAuth = (req, res, next) =>`.
MIDDLEWARE = re.compile(
    r"(?<![\w$.])(?P<export>export\s+)?(?:(?:async\s+)?function\s+(?P<name>[\w$]+)"
    r"|(?:const|let|var)\s+(?P<arrow>[\w$]+)\s*=\s*(?:async\s*)?(?:function\s*)?)"
    r"\s*\(\s*req\w*\s*,\s*res\w*\s*,\s*next\s*\)"
)


# Correccion - Poll: una URL cuyo servidor sale de variables del programa, y no de la entrada,
# solo deja cambiar la ruta y no se reporta como SSRF
# Correccion - Poll: tambien ve las funciones de archivos importadas por su nombre (#207)
# Correccion - Poll: sigue la entrada a una segunda variable y acepta mas validaciones (#260)
def find(views: Views) -> Iterator[tuple[Rule, int]]:
    yield from _open_cors(views)
    if not for_development(views.path):
        yield from _unused_protection(views)
    if "message" in views.text or "postMessage" in views.code:
        yield from _window_messages(views)
    code, text = views.code, views.text
    for match in HTML_ASSIGN.finditer(code):
        value = match.end()
        if not is_constant_value(views, value, ";\n}),") and not _sanitized(text, value):
            yield XSS_RULE, match.start()
    for match in HTML_CALL.finditer(code):
        value = match.end()
        if "insertAdjacentHTML" in match.group(0):
            value = argument_after_comma(views, match.end())
            if value is None:
                continue
        if not is_constant_value(views, value, "),") and not _sanitized(text, value):
            yield XSS_RULE, match.start()
    for match in DANGEROUS_HTML.finditer(code):
        if not is_constant_value(views, match.end(), "}") and not _sanitized(text, match.end()):
            yield XSS_RULE, match.start()
    for match in JQUERY_CALL.finditer(code):
        value = match.end()
        if is_constant_value(views, value, "),") or _sanitized(text, value):
            continue
        if match.group("name") == "html":
            if not NOT_A_VALUE.match(code[value:]):
                yield XSS_RULE, match.start("name")
        elif built_string(views, value):
            # `append(element)` moves an element: only a text with tags is read as HTML.
            span = call_arguments(views, value)
            if span and HTML_TAG.search(text[span[0] : span[1]]):
                yield XSS_RULE, match.start("name")
    for match in RESPONSE_CALL.finditer(code):
        span = call_arguments(views, match.end())
        if span and _answers_html_with_input(views, match, *span):
            yield XSS_RULE, match.start()
    for match in LINK.finditer(code):
        yield LINK_RULE, match.start()

    file_calls = _file_calls(views)
    for match in file_calls:
        span = call_arguments(views, match.end())
        if span is None:
            continue
        arguments = with_templates(views, *span)
        if ROOT_OPTION.search(arguments) or PATH_CHECK.search(arguments):
            continue
        checked = checked_values(views) | guarded_values(views)
        if carries_input(arguments, names_at(views, match.start()), checked):
            yield PATH_RULE, match.start()

    if ARCHIVE.search(text):
        entries = input_names(views, ENTRY_NAME)
        for match in file_calls:
            span = call_arguments(views, match.end())
            path = with_templates(views, span[0], first_argument_end(views, *span)) if span else ""
            if not PATH_CHECK.search(path):
                if carries_input(path, entries, guarded_values(views), ENTRY_NAME):
                    yield ARCHIVE_RULE, match.start()

    for match in FETCH_CALL.finditer(code):
        span = call_arguments(views, match.end())
        if span is None:
            continue
        start, end = _address(views, span[0], first_argument_end(views, *span))
        if FIXED_HOST.match(text[start:end]) or OWN_SITE.match(text[start:end]):
            continue
        inputs = names_at(views, match.start(), url=True)
        if host_is_fixed(text[start:end], inputs):
            continue
        if carries_input(with_templates(views, start, end), inputs, guarded_values(views)):
            yield SSRF_RULE, match.start()


def _address(views: Views, start: int, end: int) -> tuple[int, int]:
    """The address in the first argument: all of it, or the field `url` of
    `axios({ url: target, data: form })`. Other objects are read whole."""
    if not views.code.startswith("{", skip_space(views.code, start)):
        return start, end
    field = URL_FIELD.search(views.code, start, end)
    if field is None:
        return start, end
    if field.group().rstrip().endswith(":"):
        return field.end(), first_argument_end(views, field.end(), end)
    return field.start(), field.end()


def _file_calls(views: Views) -> list[re.Match[str]]:
    calls = list(FILE_CALL.finditer(views.code))
    for module in ("fs", "fs/promises"):
        calls += module_calls(views, module, FILE_FUNCTIONS)
    return list({call.start(): call for call in calls}.values())


def _sanitized(text: str, i: int) -> bool:
    return bool(SANITIZED.match(text[i : i + 200]))


def _answers_html_with_input(views: Views, call: re.Match[str], start: int, end: int) -> bool:
    """``res.send(`<h1>${req.query.name}</h1>`)``, also through a variable that holds the text.
    A value passed through another function (`escapeHtml(name)`) is taken to be safe."""
    if call.group(0).rstrip("( \n").endswith(("json", "jsonp")):
        return False
    if "text/plain" in views.text[call.start() : call.end()]:
        return False
    name = views.code[start:end].strip()
    if re.fullmatch(r"[A-Za-z_$][\w$]*", name):
        declared = re.search(
            rf"\b(?:const|let|var)\s+{re.escape(name)}\s*=\s*(?=['\"`])", views.code[:start]
        )
        token = declared and views.literal_at(declared.end())
        if not token:
            return False
        start, end = token.start, token.end
    if not HTML_TAG.search(views.text, start, end):
        return False
    return carries_input(top_level_code(views, start, end), input_names(views))


def _open_cors(views: Views) -> Iterator[tuple[Rule, int]]:
    code, text = views.code, views.text
    if "cors" in text.casefold():
        koa = "@koa/cors" in text
        for match in CREDENTIALS_ON.finditer(code):
            span = enclosing_object(code, match.start())
            if span is None:
                continue
            options = text[span[0] : span[1]]
            # `@koa/cors` sends back the site that asks when there is no `origin` option.
            if OPEN_ORIGIN.search(options) or (koa and not ORIGIN_OPTION.search(options)):
                yield CORS_RULE, match.start()
    if not ALLOW_CREDENTIALS.search(text) or ORIGIN_CHECK.search(text):
        return
    names = {m.group(1) or "origin" for m in ORIGIN_VARIABLE.finditer(text)}
    for match in ALLOW_ORIGIN.finditer(text):
        value = text[match.end() : match.end() + 120]
        name = re.match(r"[\w$]+(?![\w$.\[(])", value)
        if ORIGIN_VALUE.match(value) or (name is not None and name.group(0) in names):
            yield CORS_RULE, match.start()


def _window_messages(views: Views) -> Iterator[tuple[Rule, int]]:
    for match in WINDOW_MESSAGE.finditer(views.text):
        handler = _handler(views, match.end())
        if ".data" in handler and not SENDER_CHECK.search(handler):
            yield MESSAGE_RULE, match.start()
    for match in POST_MESSAGE.finditer(views.code):
        if match.group("receiver") in OWN_WINDOW:
            continue
        span = call_arguments(views, match.end())
        values = split_values(views, *span) if span else []
        if len(values) != 2 or not ANY_SITE.fullmatch(views.text[slice(*values[1])]):
            continue  # a worker or a port takes no site
        data = views.text[slice(*values[0])]
        words = re.findall(r"[A-Za-z_$][\w$]*", data)
        if any(is_secret_name(word) or is_session_name(word) for word in words):
            yield SECRET_MESSAGE_RULE, match.start()
        else:
            yield ANY_SITE_MESSAGE_RULE, match.start()


def _handler(views: Views, start: int) -> str:
    """The code of the function that receives the message: written there, or named."""
    rest = views.text[start : start + 200].lstrip()
    name = re.match(r"([A-Za-z_$][\w$.]*)\s*[,);\n]", rest)
    if name is None:  # `(event) => { ... }` or `function (event) { ... }`
        span = call_arguments(views, start) if views.text[start - 1] == "," else None
        end = span[1] if span else views.text.find("\n}", start) + 2
        return views.text[start:end]
    plain = re.escape(name.group(1).split(".")[-1])
    definition = re.search(
        rf"\bfunction\s+{plain}\s*\(|\b{plain}\s*[=:]\s*(?:async\s*)?(?:function\b|\([^()]*\)\s*=>|[\w$]+\s*=>)",
        views.text,
    )
    if definition is None:
        return ""
    brace = views.text.find("{", definition.end())
    span = call_arguments(views, brace + 1) if brace >= 0 else None
    return views.text[definition.start() : span[1]] if span else ""


def _unused_protection(views: Views) -> Iterator[tuple[Rule, int]]:
    """A protection kept in a name that appears only once in the file, and is not exported."""
    found = [(UNUSED_LIMIT_RULE, m) for m in LIMITER.finditer(views.code)]
    found += [(UNUSED_PROTECTION_RULE, m) for m in PROTECTION.finditer(views.code)]
    found += [
        (UNUSED_PROTECTION_RULE, m)
        for m in MIDDLEWARE.finditer(views.code)
        if is_security_check(m.group("name") or m.group("arrow"))
    ]
    for rule, match in found:
        name = match.group("name") or match.group("arrow")
        if match.group("export") or "module.exports" in views.code or "exports." in views.code:
            continue
        uses = re.findall(rf"(?<![\w$.]){re.escape(name)}(?![\w$])", views.code)
        if len(uses) == 1:
            yield rule, match.start()
