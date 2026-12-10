"""Rules for input that changes how the program itself works.

- ZTG-JS-016 A regular expression written by the user (`new RegExp(req.query.q)`): a short text
  can keep the server busy for minutes.
- ZTG-JS-017 Prototype pollution: a function that copies every key of an object into another one,
  called with the request (`merge(settings, req.body)`), or `data[a][b] = value` with keys of
  the request. The key `__proto__` then changes every object of the program.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from zero_token_guard.detectors.common.views import Views, call_arguments, first_argument_end
from zero_token_guard.detectors.javascript.checks import guarded_values
from zero_token_guard.detectors.javascript.request import DECLARATION, carries_input, input_names
from zero_token_guard.detectors.javascript.rule import js_rule
from zero_token_guard.detectors.javascript.values import outside_calls, with_templates
from zero_token_guard.rules import Rule

REGEX_RULE = js_rule(
    "ZTG-JS-016",
    "Regular expression written by the user",
    "CWE-1333",
    "A05",
    "search the text with includes(), or escape the special characters of the value first",
    "Denial_of_Service_Cheat_Sheet",
)
PROTOTYPE_RULE = js_rule(
    "ZTG-JS-017",
    "Prototype pollution",
    "CWE-1321",
    "A08",
    "copy only the fields that you expect, or skip the keys __proto__, constructor and prototype",
    "Prototype_Pollution_Prevention_Cheat_Sheet",
)

REGEX_CALL = re.compile(r"(?<![\w$.])(?:new\s+)?RegExp\s*\(")
#: `escapeRegExp(q)`, `q.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')`
ESCAPED = re.compile(r"escape\w*\s*\(|\.\s*replace(?:All)?\s*\(", re.IGNORECASE)
#: `function merge(target, source) {`, `const merge = (target, source) => {`
FUNCTION = re.compile(
    r"\bfunction\s+(?P<name>[\w$]+)\s*\([^()]*\)[^{;]*\{"
    r"|\b(?:const|let|var)\s+(?P<name2>[\w$]+)\s*=\s*(?:async\s+)?(?:function\s*)?\([^()]*\)"
    r"[^{;]*\{"
)
#: The loop over the keys, and the copy of each one.
KEYS_LOOP = re.compile(r"\bfor\s*\(\s*(?:const|let|var)\s+[\w$]+\s+in\b|\bObject\s*\.\s*keys\s*\(")
KEY_COPY = re.compile(r"[\w$]\s*\[\s*[\w$]+\s*\]\s*=(?!=)")
#: The function skips the dangerous keys, or the target has no prototype.
KEY_CHECK = re.compile(
    r"__proto__|['\"`](?:constructor|prototype)['\"`]|Object\s*\.\s*create\(\s*null"
    r"|\b(?:target|dest\w*|into|base)\s*\.\s*hasOwn"
    r"|hasOwn\w*\s*(?:\.\s*call\s*)?\(\s*(?:target|dest\w*|into|base)\b"
)
#: `data[first][second] = value`
TWO_KEYS = re.compile(
    r"[\w$]\s*\[(?P<first>[^\[\]]+)\]\s*\[(?P<second>[^\[\]]+)\]\s*=(?!=)", re.MULTILINE
)


def find(views: Views) -> Iterator[tuple[Rule, int]]:
    for match in REGEX_CALL.finditer(views.code):
        span = call_arguments(views, match.end())
        if span is None:
            continue
        start, end = span[0], first_argument_end(views, *span)
        if ESCAPED.search(views.code, start, end):
            continue
        code = outside_calls(with_templates(views, start, end))
        if carries_input(code, input_names(views), _escaped(views) | guarded_values(views)):
            yield REGEX_RULE, match.start()

    for name in _merge_functions(views):
        for match in re.finditer(rf"(?<![\w$.]){re.escape(name)}\s*\(", views.code):
            span = call_arguments(views, match.end())
            if span and carries_input(views.code[slice(*span)], input_names(views)):
                yield PROTOTYPE_RULE, match.start()

    if not KEY_CHECK.search(views.text):
        for match in TWO_KEYS.finditer(views.code):
            names = input_names(views)
            if all(
                carries_input(match.group(key), names, guarded_values(views))
                for key in ("first", "second")
            ):
                yield PROTOTYPE_RULE, match.start()


def _escaped(views: Views) -> set[str]:
    """`const pattern = escapeRegExp(req.query.q)`."""
    return {
        match.group("name")
        for match in DECLARATION.finditer(views.code)
        if match.group("name") and ESCAPED.search(match.group("value"))
    }


def _merge_functions(views: Views) -> Iterator[str]:
    """Functions that call themselves to copy every key, without skipping `__proto__`."""
    if not (KEYS_LOOP.search(views.code) and KEY_COPY.search(views.code)):
        return
    for match in FUNCTION.finditer(views.code):
        name = match.group("name") or match.group("name2")
        span = call_arguments(views, match.end())  # up to the bracket that closes the function
        if span is None:
            continue
        body = views.code[slice(*span)]
        if (
            KEYS_LOOP.search(body)
            and KEY_COPY.search(body)
            and re.search(rf"(?<![\w$.]){re.escape(name)}\s*\(", body)
            and not KEY_CHECK.search(views.text[slice(*span)])
        ):
            yield name
