"""Rules for data sent without encryption (#212).

- ZTG-JS-048 A password, a token or an `Authorization` header sent to an `http://` address, with
  `fetch`, `axios`, `got` or the `http` module.
- ZTG-JS-049 Any other request to a constant `http://` address. Medium severity.

The same computer, private addresses and names without a dot (other containers) are left out.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from zero_token_guard.detectors.common.addresses import has_password, is_plain_http
from zero_token_guard.detectors.common.files import for_development
from zero_token_guard.detectors.common.names import is_sent_secret
from zero_token_guard.detectors.common.views import Views, call_arguments, split_values
from zero_token_guard.detectors.javascript.rule import js_rule
from zero_token_guard.detectors.javascript.values import with_templates
from zero_token_guard.detectors.javascript.web import FETCH_CALL
from zero_token_guard.findings import Severity
from zero_token_guard.rules import Rule

SECRET_RULE = js_rule(
    "ZTG-JS-048",
    "Password sent without encryption",
    "CWE-319",
    "A04",
    "use the https:// address of the service",
    "Transport_Layer_Security_Cheat_Sheet",
)
PLAIN_RULE = js_rule(
    "ZTG-JS-049",
    "Request sent without encryption",
    "CWE-319",
    "A04",
    "use the https:// address of the service",
    "Transport_Layer_Security_Cheat_Sheet",
    severity=Severity.MEDIUM,
)
#: `const API = 'http://api.example.com'`
CONSTANT = r"(?<![\w$.])(?:const|let|var)\s+{name}\s*(?::[^=;\n]+)?=\s*"
NAME = re.compile(r"[A-Za-z_$][\w$]*")
#: The template starts with a constant: `${API}/login`.
FIRST_VALUE = re.compile(r"`\$\{\s*([A-Za-z_$][\w$]*)\s*\}")
#: `cancelToken: source.token` of axios stops a request and is not sent.
CANCEL = re.compile(r"\bcancelToken\s*:\s*[\w$.]+")
#: `password`, `user.password`. Not `password.length` or `token(`: those send something else.
WORD = re.compile(r"(?<![\w$])[A-Za-z_$][\w$]*(?![\w$]|\s*[(.])")


def find(views: Views) -> Iterator[tuple[Rule, int]]:
    if "http://" not in views.text or for_development(views.path):
        return
    for match in FETCH_CALL.finditer(views.code):
        span = call_arguments(views, match.end())
        values = split_values(views, *span) if span else []
        if not values:
            continue
        address = _address(views, *values[0])
        if not is_plain_http(address):
            continue
        sent = has_password(address) or any(_has_secret(views, *value) for value in values)
        yield (SECRET_RULE if sent else PLAIN_RULE), match.start()


def _address(views: Views, start: int, end: int) -> str:
    """The text that the address starts with, also when it is kept in a constant of the file."""
    text = views.text[start:end].strip()
    name = NAME.match(text) or FIRST_VALUE.match(text)
    if name is None:
        return text[1:].partition("${")[0].rstrip("'\"`")
    constant = re.compile(CONSTANT.format(name=re.escape(name.group(name.lastindex or 0))))
    found = [views.literal_at(m.end()) for m in constant.finditer(views.code)]
    if len(found) != 1 or found[0] is None:
        return ""
    return views.text[found[0].start + 1 : found[0].end - 1].partition("${")[0]


def _has_secret(views: Views, start: int, end: int, depth: int = 0) -> bool:
    """`{ body: JSON.stringify({ user, password }) }`, or a constant that keeps that object."""
    code = CANCEL.sub(" ", with_templates(views, start, end))
    if any(is_sent_secret(word) for word in WORD.findall(code)):
        return True
    for token in views.tokens:  # `'Authorization': ...`
        if token.kind == "string" and start <= token.start and token.end <= end:
            after = views.code[token.end : token.end + 5].lstrip()
            if after.startswith(":") and is_sent_secret(
                views.text[token.start + 1 : token.end - 1]
            ):
                return True
    if depth:
        return False
    for match in NAME.finditer(code):
        for declared in re.finditer(CONSTANT.format(name=re.escape(match.group())), views.code):
            if views.code.startswith("{", declared.end()):
                inside = call_arguments(views, declared.end() + 1)
                if inside and _has_secret(views, *inside, depth + 1):
                    return True
    return False
