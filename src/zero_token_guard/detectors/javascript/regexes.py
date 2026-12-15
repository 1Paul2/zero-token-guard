"""A rule for regular expressions written in the code that can block the program (#221).

- ZTG-JS-053 An expression such as `/^(\\w+\\s?)*$/`, which takes a time that doubles with each
  letter of some texts, used on input: `/.../.test(req.body.name)`, `req.query.q.match(/.../)`,
  or through a constant that keeps the expression. `common/regexes.py` says which expressions are
  slow. A value whose `length` is checked, or that is cut (`slice`), is accepted.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from zero_token_guard.detectors.common.regexes import is_slow
from zero_token_guard.detectors.common.views import Token, Views, call_arguments
from zero_token_guard.detectors.javascript.request import (
    REGEX_DECLARATION,
    carries_input,
    input_names,
)
from zero_token_guard.detectors.javascript.rule import js_rule
from zero_token_guard.detectors.javascript.values import with_templates
from zero_token_guard.rules import Rule

SLOW_RULE = js_rule(
    "ZTG-JS-053",
    "Regular expression that can block the program",
    "CWE-1333",
    "A05",
    "do not put a repetition inside another one, as in (a+)+, and limit the length of the text "
    "before you search in it",
    "Denial_of_Service_Cheat_Sheet",
)
#: `/.../.test(`, `PATTERN.exec(`: the text is the argument.
USED_ON = re.compile(r"\s*\.\s*(?:test|exec)\s*\(")
#: `text.match(/.../`, `text.replace(PATTERN`: the text is before the point.
SEARCHED = re.compile(
    r"(?P<text>(?:await\s+)?[\w$]+(?:\s*\??\.\s*[\w$]+|\([^()]*\))*)\s*\??\.\s*"
    r"(?:match|matchAll|replace|replaceAll|search|split)\s*\(\s*$"
)
CUT = re.compile(r"\.\s*(?:slice|substring|substr)\s*\(")
NAME = re.compile(r"[\w$]+(?:\s*\.\s*[\w$]+)*")


def find(views: Views) -> Iterator[tuple[Rule, int]]:
    for token in views.tokens:
        if token.kind != "regex":
            continue
        written = views.text[token.start : token.end]
        end = written.rfind("/")
        if not is_slow(written[1:end], "i" in written[end:]):
            continue
        for start, stop in _uses(views, token):
            text = with_templates(views, start, stop)
            if carries_input(text, input_names(views)) and not _is_short(views, text):
                yield SLOW_RULE, start


def _uses(views: Views, token: Token) -> Iterator[tuple[int, int]]:
    """The span of each text that the expression is used on."""
    places = [(token.start, token.end)]
    declared = REGEX_DECLARATION.search(views.code, 0, token.start)
    if declared:
        name = rf"(?<![\w$.]){re.escape(declared.group(1))}(?![\w$])"
        places += [match.span() for match in re.finditer(name, views.code)]
    for start, end in places:
        used = USED_ON.match(views.code, end)
        span = call_arguments(views, used.end()) if used else None
        if span:
            yield span
        searched = SEARCHED.search(views.code, max(0, start - 200), start)
        if searched:
            yield searched.span("text")


def _is_short(views: Views, text: str) -> bool:
    """`text.slice(0, 100)`, or the file looks at `text.length`."""
    if CUT.search(text):
        return True
    name = NAME.search(text)
    if name is None:
        return False
    parts = r"\s*\.\s*".join(re.escape(part.strip()) for part in name.group().split("."))
    return re.search(rf"(?<![\w$.]){parts}\s*\.\s*length\b", views.code) is not None
