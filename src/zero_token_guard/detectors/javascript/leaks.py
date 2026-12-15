"""Rules for information that ends up where it can be read: logs and answers.

- ZTG-JS-006 A password, token or key passed to `console.log` or a logger
  (`logger.info(...)`), or all the headers or cookies of the request, which have the session
  of the user: `console.log(req.headers)`.
- ZTG-JS-007 An error's stack trace sent in an HTTP response (`res.send(err.stack)`,
  `res.status(500).json({ stack: err.stack })`).
- ZTG-JS-045 An AI SDK that runs in the browser (`dangerouslyAllowBrowser: true`) with the
  key of the server: from the environment, written in the code, or read by the SDK itself
  (#168). A key that the user types in, in a variable, is the user's own and is left out.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from zero_token_guard.detectors.common.files import for_development
from zero_token_guard.detectors.common.names import is_secret_name
from zero_token_guard.detectors.common.views import Views, call_arguments
from zero_token_guard.detectors.javascript.rule import js_rule
from zero_token_guard.detectors.javascript.values import (
    CHAIN,
    enclosing_object,
    top_level_code,
    with_templates,
)
from zero_token_guard.rules import Rule

LOG_SECRET_RULE = js_rule(
    "ZTG-JS-006",
    "Secret written to a log",
    "CWE-532",
    "A09",
    "log that the value was used, never the value itself; mask it if it must be identified",
    "Logging_Cheat_Sheet",
)
STACK_RULE = js_rule(
    "ZTG-JS-007",
    "Error details sent to the client",
    "CWE-209",
    "A10",
    "log err.stack on the server and answer with a generic message and an error ID",
    "Error_Handling_Cheat_Sheet",
)
BROWSER_AI_RULE = js_rule(
    "ZTG-JS-045",
    "AI key sent to the browser",
    "CWE-200",
    "A01",
    "call the model from a server route that keeps the key, and revoke the key",
    "Secrets_Management_Cheat_Sheet",
)

#: `console.log(`, `logger.info(`, `this.logger.warn(`, `log.error(`.
LOG_CALL = re.compile(
    r"(?<![\w$])(?:console|[\w$]*[lL]ogger|log|LOG|_log)\s*\.\s*"
    r"(?:log|info|warn|warning|error|debug|trace|fatal|verbose)\s*\("
)
#: `req.headers` and `req.cookies` written whole, after `(`, `,`, `:` or `${`, and before the end
#: of the value. Not `req.headers.host`, `req.headers['host']` or `mask(req.headers)`.
WHOLE_SESSION = re.compile(
    r"(?:^|[,:+{?`])\s*(?:(?:ctx|c)\s*\.\s*)?(?:req|request)\s*\.\s*(?:headers|cookies)\s*(?=$|[,}+)`])"
)
TO_TEXT = re.compile(r"\bJSON\s*\.\s*stringify\s*\(")
# Correccion - Poll: acepta cadenas como res.status(...).type(...).send(...) en varias lineas
#: `res.send(`, `res.status(500).json(`, `response.end(`, `reply.send(`, and longer chains
#: over several lines: `res.status(code)\n  .type('text/plain')\n  .send(`.
RESPONSE_CALL = re.compile(
    r"(?<![\w$.])(?:res|response|reply)\s*"
    r"(?:\.\s*(?:status|code|type|contentType|set|header|setHeader|append|vary)"
    r"\s*\([^()]*\)\s*)*"
    r"\.\s*(?:send|json|jsonp|end|write)\s*\("
)


#: The option of the OpenAI and Anthropic SDKs that lets them run in a page.
ALLOW_BROWSER = re.compile(r"\bdangerouslyAllowBrowser\s*:\s*true\b")
#: `apiKey: <value>` in the options; group 1 is the value.
API_KEY_OPTION = re.compile(r"\bapiKey\s*:\s*([^,}\n]+)")
#: A key of the server: from the environment, or written in the code.
SERVER_KEY = re.compile(r"^(?:process\.env|import\.meta\.env)\b|^[\"'`]")


# Correccion - Poll: also reports AI SDKs that send the key of the server to the browser (#168).
def find(views: Views) -> Iterator[tuple[Rule, int]]:
    if not for_development(views.path):
        for match in ALLOW_BROWSER.finditer(views.code):
            if _uses_server_key(views, match.start()):
                yield BROWSER_AI_RULE, match.start()
    for match in LOG_CALL.finditer(views.code):
        span = call_arguments(views, match.end())
        if span and _shows_secret(views, *span):
            yield LOG_SECRET_RULE, match.start()
    for match in RESPONSE_CALL.finditer(views.code):
        span = call_arguments(views, match.end())
        if span and _sends_stack(views, *span):
            yield STACK_RULE, match.start()


# Correccion - Poll: las cabeceras y las cookies completas tienen la sesion del usuario (#214)
def _shows_secret(views: Views, start: int, end: int) -> bool:
    if not for_development(views.path):
        if WHOLE_SESSION.search(TO_TEXT.sub("", with_templates(views, start, end))):
            return True
    code = top_level_code(views, start, end)
    for match in CHAIN.finditer(code):
        after = code[match.end() :].lstrip()
        if after.startswith(":"):
            continue  # an object key: `{ password: "..." }` names it, the value decides
        last = re.split(r"\s*\??\.\s*", match.group(0))[-1]
        if is_secret_name(last):
            return True
    return False


def _sends_stack(views: Views, start: int, end: int) -> bool:
    code = top_level_code(views, start, end)
    return any(
        re.split(r"\s*\??\.\s*", m.group(0))[-1] == "stack" and "." in m.group(0)
        for m in CHAIN.finditer(code)
    )


def _uses_server_key(views: Views, position: int) -> bool:
    """The options around `position` give a key of the server, or no key, so the SDK reads
    `OPENAI_API_KEY` or `ANTHROPIC_API_KEY` itself."""
    span = enclosing_object(views.code, position)
    if span is None:
        return False
    options = views.text[span[0] : span[1]]
    key = API_KEY_OPTION.search(options)
    if key is None:
        return re.search(r"\bapiKey\b", options) is None
    return SERVER_KEY.match(key.group(1).strip()) is not None
