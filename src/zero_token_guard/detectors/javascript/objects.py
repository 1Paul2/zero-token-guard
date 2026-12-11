"""Rules for input that changes how the program itself works.

- ZTG-JS-016 A regular expression written by the user (`new RegExp(req.query.q)`): a short text
  can keep the server busy for minutes.
- ZTG-JS-017 Prototype pollution: a function that copies every key of an object into another one,
  called with the request (`merge(settings, req.body)`), or `data[a][b] = value` with keys of
  the request. The key `__proto__` then changes every object of the program.
- ZTG-JS-032 The whole body of the request saved in the database: `User.create(req.body)`,
  `findByIdAndUpdate(id, req.body)`, `new User(req.body)` with `.save()`,
  `Object.assign(user, req.body)`,
  `{ ...req.body }` and Prisma's `data: req.body`. The client can then set any field, such as
  `isAdmin`. Files that check the body with a schema are not reported.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from zero_token_guard.detectors.common.views import (
    Views,
    call_arguments,
    first_argument_end,
    split_values,
)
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


MASS_RULE = js_rule(
    "ZTG-JS-032",
    "Whole request body saved to the database",
    "CWE-915",
    "A08",
    "pick the fields you expect, create({ email, name }), or parse the body with a schema first",
    "Mass_Assignment_Cheat_Sheet",
)
#: Calls of ORMs and drivers that save every field of the object they get.
SAVE_CALL = re.compile(
    r"\.\s*(?:create|insert(?:One|Many)?|update(?:One|Many)?|find(?:ById|One)AndUpdate|upsert"
    r"|build|bulkCreate)\s*\(|\bObject\s*\.\s*assign\s*\("
    r"|\bnew\s+(?!(?:URLSearchParams|Map|Set|Error|Date|Buffer|FormData|Headers|Request|Response"
    r"|Blob|URL|Promise|RegExp|Array|Object|Proxy)\b)[A-Z][\w$]*\s*\("
)
BODY = r"(?:req|request|ctx\s*\.\s*request)\s*\.\s*body"
WHOLE_BODY = re.compile(BODY)
#: `{ ...req.body }`, `data: req.body` (Prisma), `$set: req.body` (MongoDB).
BODY_INSIDE = re.compile(
    rf"(?:\.\.\.|\b(?:data|values|attributes)\s*:|\$set\s*:)\s*{BODY}\b(?!\s*(?:\??\.|\[))"
)
#: `const data = req.body;`: a name for the whole body.
BODY_COPY = re.compile(rf"\b(?:const|let|var)\s+([\w$]+)\s*=\s*{BODY}\s*(?:;|$)", re.MULTILINE)
SAVE = re.compile(r"\.\s*save\s*\(")
#: `hash.update(req.body)` adds the body to a hash, it does not save it.
HASH_RECEIVER = re.compile(
    r"create(?:Hash|Hmac|Cipheriv|Decipheriv|Sign|Verify)\b|\w*(?:hash|hmac|cipher|sign|verify"
    r"|digest|md5|sha\d*)\w*\s*$",
    re.IGNORECASE,
)
#: A check of the body with a schema, which keeps only the fields that it names.
VALIDATION = re.compile(
    r"\bz\s*\.\s*object\b|\bJoi\s*\.|\byup\s*\.|\bvalidationResult\b|\bcheckSchema\b"
    r"|\bmatchedData\b|\bcelebrate\b|\bnew\s+Ajv\b"
)


def find(views: Views) -> Iterator[tuple[Rule, int]]:
    yield from _mass_assignment(views)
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


def _mass_assignment(views: Views) -> Iterator[tuple[Rule, int]]:
    if not WHOLE_BODY.search(views.code) or VALIDATION.search(views.code):
        return
    copies = {match.group(1) for match in BODY_COPY.finditer(views.code)}
    for match in SAVE_CALL.finditer(views.code):
        span = call_arguments(views, match.end())
        if span is None:
            continue
        if match.group().lstrip(". \t").startswith("update"):
            before = views.code[max(0, match.start() - 200) : match.start()]
            if HASH_RECEIVER.search(re.split(r"[;{}\n]", before)[-1]):
                continue
        values = [views.code[a:b].strip() for a, b in split_values(views, *span)]
        if match.group().startswith("new") and not SAVE.search(views.code):
            continue  # a constructor of another file may pick the fields; Mongoose saves
        if match.group().startswith("Object"):
            values = values[1:] if values and values[0] != "{}" else []
        if any(_whole_body(value, copies) for value in values):
            yield MASS_RULE, match.start()


def _whole_body(value: str, copies: set[str]) -> bool:
    if WHOLE_BODY.fullmatch(value) or value in copies:
        return True
    return value.startswith("{") and bool(BODY_INSIDE.search(value))
