"""Rules for information that ends up where it can be read: logs and answers.

- ZTG-JS-006 A password, token or key passed to `console.log` or a logger
  (`logger.info(...)`).
- ZTG-JS-007 An error's stack trace sent in an HTTP response (`res.send(err.stack)`,
  `res.status(500).json({ stack: err.stack })`).
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from zero_token_guard.detectors.common.names import is_secret_name
from zero_token_guard.detectors.common.views import Views, call_arguments
from zero_token_guard.detectors.javascript.rule import js_rule
from zero_token_guard.detectors.javascript.values import CHAIN, top_level_code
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

#: `console.log(`, `logger.info(`, `this.logger.warn(`, `log.error(`.
LOG_CALL = re.compile(
    r"(?<![\w$])(?:console|[\w$]*[lL]ogger|log|LOG|_log)\s*\.\s*"
    r"(?:log|info|warn|warning|error|debug|trace|fatal|verbose)\s*\("
)
# Correccion - Poll: acepta cadenas como res.status(...).type(...).send(...) en varias lineas
#: `res.send(`, `res.status(500).json(`, `response.end(`, `reply.send(`, and longer chains
#: over several lines: `res.status(code)\n  .type('text/plain')\n  .send(`.
RESPONSE_CALL = re.compile(
    r"(?<![\w$.])(?:res|response|reply)\s*"
    r"(?:\.\s*(?:status|code|type|contentType|set|header|setHeader|append|vary)"
    r"\s*\([^()]*\)\s*)*"
    r"\.\s*(?:send|json|jsonp|end|write)\s*\("
)


def find(views: Views) -> Iterator[tuple[Rule, int]]:
    for match in LOG_CALL.finditer(views.code):
        span = call_arguments(views, match.end())
        if span and _shows_secret(views, *span):
            yield LOG_SECRET_RULE, match.start()
    for match in RESPONSE_CALL.finditer(views.code):
        span = call_arguments(views, match.end())
        if span and _sends_stack(views, *span):
            yield STACK_RULE, match.start()


def _shows_secret(views: Views, start: int, end: int) -> bool:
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
