"""Rules for web applications: what they show, what they open and what they fetch.

- ZTG-JS-002 HTML built from variables: `innerHTML`/`outerHTML`/`srcdoc` assignments,
  `insertAdjacentHTML`, `document.write`, React `dangerouslySetInnerHTML`, jQuery `html()` and
  the jQuery calls that read HTML (`append`...), and an HTML answer with request data
  (``res.send(`<h1>${req.query.name}</h1>`)``). Values passed through a sanitizer
  (`DOMPurify.sanitize(...)`, `escapeHtml(...)`) are not reported.
- ZTG-JS-008 A file sent, read, written or deleted at a path taken from the request
  (`res.sendFile(req.query.file)`, `fs.readFile(path.join(dir, req.params.name))`), also
  through a variable declared from it. `{ root: folder }` and `path.basename` count as checks.
- ZTG-JS-009 A URL taken from the request fetched by the server (`fetch`, `axios`, `got`,
  `http.get`), unless the scheme and host are written in the code.
- ZTG-JS-010 A link to an address that a user wrote (`<a href={user.website}>`), where
  `javascript:...` runs code. Medium severity: React 19 and later block it.
- ZTG-JS-015 A file of an archive written at the path that the archive says
  (`path.join(folder, entry.entryName)`), which can be `../../.bashrc`.
- ZTG-JS-021 A webhook handler that trusts a known payment provider's event without
  checking its signature (CWE-345, #208). ZTG-JS-022 is the same at medium severity for
  other webhook handlers. Recognition is handler-scoped: the route string, the file's
  last path segments, or provider event fields in the handler's own body — never a
  provider word anywhere in the file, and never an ancestor folder's name. The check
  must be in the handler or a same-file function it calls.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from pathlib import Path

from zero_token_guard.detectors.common.views import (
    Views,
    argument_after_comma,
    call_arguments,
    first_argument_end,
)
from zero_token_guard.detectors.javascript.checks import guarded_values
from zero_token_guard.detectors.javascript.leaks import RESPONSE_CALL
from zero_token_guard.detectors.javascript.request import (
    FIXED_HOST,
    PATH_CHECK,
    carries_input,
    checked_values,
    input_names,
)
from zero_token_guard.detectors.javascript.rule import js_rule
from zero_token_guard.detectors.javascript.values import (
    built_string,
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

WEBHOOK_RULE = js_rule(
    "ZTG-JS-021",
    "Webhook accepted without checking the provider signature",
    "CWE-345",
    "A08",
    "verify the signature before trusting the event: constructEvent (Stripe), "
    "createHmac + timingSafeEqual, or your provider's verify helper",
    "Input_Validation_Cheat_Sheet",
)
#: The same rule at medium severity, for webhook handlers that are not a known
#: payment provider's (see the Python twin, ZTG-PY-028).
WEBHOOK_RULE_MEDIUM = js_rule(
    "ZTG-JS-022",
    "Webhook accepted without checking the provider signature",
    "CWE-345",
    "A08",
    "verify the signature before trusting the event (HMAC comparison, "
    "timing-safe, against the provider's secret)",
    "Input_Validation_Cheat_Sheet",
    Severity.MEDIUM,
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

# --- webhooks without a signature check (ZTG-JS-021/022, CWE-345, #208) -----------------------
# A webhook address is public: anyone can POST "the payment was completed". Recognition is
# handler-scoped (redesigned after the #217 review): a handler qualifies by its route string,
# its file's last path segments, or provider event fields *in its own body* — never by a
# provider word anywhere in the file, and never by an ancestor folder's name (the hook
# receives absolute paths, so `C:\...\stripe\shop\app.js` must not match). The signature
# check must be in the handler or in a same-file function it calls.

WEBHOOK_WORD = re.compile(r"webhook|stripe|github|paypal|clerk", re.IGNORECASE)
PAYMENT_PROVIDER = re.compile(r"stripe|paypal", re.IGNORECASE)
WEBHOOK_EVENT = re.compile(
    r"\.type\b[^;\n]{0,80}(?:checkout\.session\.completed|payment_intent|invoice\.|charge\.)"
    r"|x-github-event|svix-id|stripe-signature",
    re.IGNORECASE,
)
PAYMENT_EVENT = re.compile(
    r"\.type\b[^;\n]{0,80}(?:checkout\.session\.completed|payment_intent|invoice\.|charge\.)",
    re.IGNORECASE,
)
ROUTE_HANDLER = re.compile(r"(?:app|router|server)\s*\.\s*(?:post|use|all)\s*\(")
HANDLER_DECL = re.compile(
    r"(?:export\s+(?:async\s+)?function\s+(?:POST|post|handleWebhook|webhookHandler|stripeWebhook)\b"
    r"|(?:async\s+)?function\s+(?:handleWebhook|webhookHandler|stripeWebhook)\b"
    r"|\(\s*(?:req|request|event)\b[^)]*\)\s*=>)",
    re.IGNORECASE,
)
FUNCTION_DEF = re.compile(
    r"(?:\bfunction\s+([A-Za-z_$][\w$]*)\s*\("
    r"|\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?\()"
)
VERIFIER_CALL = re.compile(r"[A-Za-z_$][\w$]*(?:verify|signature)[\w$]*\s*\(", re.IGNORECASE)
SVIX_USE = re.compile(r"\bsvix\b|from\s+['\"]svix|require\s*\(\s*['\"]svix", re.IGNORECASE)


def _path_tail(path: Path) -> str:
    """The file's last two path segments: enough for `api/stripe/route.ts`, never an
    ancestor folder's name from an absolute path."""
    parts = [part for part in path.parts if part not in ("/", "\\")]
    return "/".join(parts[-2:]) if parts else str(path)


def _brace_span(code: str, start: int) -> tuple[int, int]:
    """(body_start, body_end) of the first `{…}` at or after `start`, brace-matched on the
    code view (strings/comments blanked); the whole rest when unbalanced."""
    opening = code.find("{", start)
    if opening < 0:
        return start, len(code)
    depth = 0
    for i in range(opening, len(code)):
        if code[i] == "{":
            depth += 1
        elif code[i] == "}":
            depth -= 1
            if depth == 0:
                return opening + 1, i
    return opening + 1, len(code)


def _handler_spans(views: Views) -> list[tuple[int, int, int]]:
    """(handler_start, body_start, body_end) for each route registration / declaration."""
    code = views.code
    spans: list[tuple[int, int, int]] = []
    for match in ROUTE_HANDLER.finditer(code):
        start, end = _brace_span(code, match.end())
        spans.append((match.start(), start, end))
    for match in HANDLER_DECL.finditer(code):
        start, end = _brace_span(code, match.end())
        spans.append((match.start(), start, end))
    return spans


def _route_text(views: Views, handler_start: int) -> str:
    """The first string literal at or after the handler start (its route, when registered)."""
    for tok in views.tokens:
        if tok.start < handler_start:
            continue
        if tok.kind in {"string", "template"}:
            return views.text[tok.start + 1 : tok.end - 1]
        break
    return ""


def _checks_signature_in(text: str) -> bool:
    """A signature check in this code: a verifier call, svix, or createHmac paired with
    a timing-safe comparison (createHmac alone may serve another purpose)."""
    if SVIX_USE.search(text) or "constructEvent" in text:
        return True
    if VERIFIER_CALL.search(text):
        return True
    return "createHmac" in text and "timingSafeEqual" in text


def _webhook_findings(views: Views) -> list[tuple[Rule, int]]:
    """(rule, handler_offset) per unverified webhook handler (redesigned, #217 review):
    handler-scoped recognition and handler-scoped signature checks."""
    text, code = views.text, views.code
    tail = _path_tail(views.path)
    functions: dict[str, str] = {}
    for match in FUNCTION_DEF.finditer(code):
        name = match.group(1) or match.group(2)
        start, end = _brace_span(code, match.end())
        functions.setdefault(name, text[start:end])
    out: list[tuple[Rule, int]] = []
    for handler_start, body_start, body_end in _handler_spans(views):
        body = text[body_start:body_end]
        route_text = _route_text(views, handler_start)
        payment = bool(PAYMENT_PROVIDER.search(route_text) or PAYMENT_PROVIDER.search(tail))
        event = WEBHOOK_EVENT.search(body) is not None
        word = (
            WEBHOOK_WORD.search(route_text) is not None
            or WEBHOOK_WORD.search(tail) is not None
            or event
        )
        if not word:
            continue
        if _checks_signature_in(body):
            continue
        called = set(re.findall(r"(?<![\w$.])([A-Za-z_$][\w$]*)\s*\(", body))
        if any(_checks_signature_in(functions[name]) for name in called if name in functions):
            continue
        rule = WEBHOOK_RULE if (payment or PAYMENT_EVENT.search(body)) else WEBHOOK_RULE_MEDIUM
        out.append((rule, handler_start))
    return out


# Correccion - Poll: se agregan jQuery, srcdoc, las respuestas con HTML y los enlaces
def find(views: Views) -> Iterator[tuple[Rule, int]]:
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

    inputs: set[str] | None = None
    checked: set[str] | None = None
    for match in FILE_CALL.finditer(code):
        span = call_arguments(views, match.end())
        if span is None:
            continue
        arguments = with_templates(views, *span)
        if ROOT_OPTION.search(arguments) or PATH_CHECK.search(arguments):
            continue
        inputs = input_names(views) if inputs is None else inputs
        checked = checked_values(views) if checked is None else checked
        if carries_input(arguments, inputs, checked):
            yield PATH_RULE, match.start()

    if ARCHIVE.search(text):
        entries = input_names(views, ENTRY_NAME)
        for match in FILE_CALL.finditer(code):
            span = call_arguments(views, match.end())
            path = with_templates(views, span[0], first_argument_end(views, *span)) if span else ""
            if not PATH_CHECK.search(path):
                if carries_input(path, entries, guarded_values(views), ENTRY_NAME):
                    yield ARCHIVE_RULE, match.start()

    for match in FETCH_CALL.finditer(code):
        span = call_arguments(views, match.end())
        if span is None:
            continue
        start, end = span[0], first_argument_end(views, *span)
        if FIXED_HOST.match(text[start:end]):
            continue
        inputs = input_names(views) if inputs is None else inputs
        if carries_input(with_templates(views, start, end), inputs, guarded_values(views)):
            yield SSRF_RULE, match.start()

    yield from _webhook_findings(views)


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
