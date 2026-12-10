"""Rules for web applications: what they show, what they open and what they fetch.

- ZTG-JS-002 HTML built from variables: `innerHTML`/`outerHTML` assignments,
  `insertAdjacentHTML`, `document.write`, React `dangerouslySetInnerHTML`. Values passed
  through a sanitizer (`DOMPurify.sanitize(...)`) are not reported.
- ZTG-JS-008 A file sent, read, written or deleted at a path taken from the request
  (`res.sendFile(req.query.file)`, `fs.readFile(path.join(dir, req.params.name))`), also
  through a variable declared from it. `{ root: folder }` and `path.basename` count as checks.
- ZTG-JS-009 A URL taken from the request fetched by the server (`fetch`, `axios`, `got`,
  `http.get`), unless the scheme and host are written in the code.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from zero_token_guard.detectors.common.views import (
    Views,
    argument_after_comma,
    call_arguments,
    first_argument_end,
)
from zero_token_guard.detectors.javascript.request import (
    FIXED_HOST,
    PATH_CHECK,
    carries_input,
    checked_values,
    input_names,
)
from zero_token_guard.detectors.javascript.rule import js_rule
from zero_token_guard.detectors.javascript.values import is_constant_value, with_templates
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

HTML_ASSIGN = re.compile(r"\.(?:innerHTML|outerHTML)\s*\+?=(?!=)")
HTML_CALL = re.compile(r"(?:\bdocument\s*\.\s*write(?:ln)?|\.insertAdjacentHTML)\s*\(")
DANGEROUS_HTML = re.compile(r"dangerouslySetInnerHTML\s*=\s*\{\s*\{\s*__html\s*:")
SANITIZED = re.compile(r"^\s*(?:[\w$.]*\.)?sanitize\w*\s*\(|^\s*DOMPurify\b", re.IGNORECASE)
#: Express and `fs` functions that send, read, write or delete the file at the path they get.
FILE_CALL = re.compile(
    r"(?<![\w$.])(?:(?:res|response)\s*\.\s*(?:sendFile|download)"
    r"|(?:fs|fsp|fsPromises)(?:\s*\.\s*promises)?\s*\.\s*(?:readFile|readFileSync|createReadStream"
    r"|writeFile|writeFileSync|createWriteStream|appendFile|appendFileSync|unlink|unlinkSync"
    r"|rm|rmSync|readdir|readdirSync))\s*\("
)
#: `{ root: folder }`: Express then refuses paths that leave the folder.
ROOT_OPTION = re.compile(r"\broot\s*:")
#: HTTP clients that fetch the URL in their first argument.
FETCH_CALL = re.compile(
    r"(?<![\w$.])(?:fetch|axios(?:\s*\.\s*(?:get|post|put|patch|delete|head|request))?"
    r"|got(?:\s*\.\s*(?:get|post|put|patch|delete|head))?|https?\s*\.\s*(?:get|request))\s*\("
)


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

    for match in FETCH_CALL.finditer(code):
        span = call_arguments(views, match.end())
        if span is None:
            continue
        start, end = span[0], first_argument_end(views, *span)
        if FIXED_HOST.match(text[start:end]):
            continue
        inputs = input_names(views) if inputs is None else inputs
        if carries_input(with_templates(views, start, end), inputs):
            yield SSRF_RULE, match.start()


def _sanitized(text: str, i: int) -> bool:
    return bool(SANITIZED.match(text[i : i + 200]))
