"""Rule for pages that send the visitor to another address.

- ZTG-JS-014 A redirect to an address taken from the request or from the URL of the page:
  `res.redirect(req.query.next)`, `NextResponse.redirect`, `redirect` from Next.js and
  `window.location = params.get('next')`. A path of the same site (`'/users/' + id`) and a
  value that is checked before are accepted.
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
from zero_token_guard.detectors.javascript.checks import guarded_values, is_check
from zero_token_guard.detectors.javascript.imports import module_calls
from zero_token_guard.detectors.javascript.request import (
    FIXED_HOST,
    REQUEST_INPUT,
    carries_input,
    input_names,
)
from zero_token_guard.detectors.javascript.rule import js_rule
from zero_token_guard.detectors.javascript.values import outside_calls, with_templates
from zero_token_guard.rules import Rule

REDIRECT_RULE = js_rule(
    "ZTG-JS-014",
    "Redirect to an address chosen by the user",
    "CWE-601",
    "A01",
    "redirect only to paths of your site, or check the host of the address against a list",
    "Unvalidated_Redirects_and_Forwards_Cheat_Sheet",
)

#: The request, or the part after `?` in the address of the page.
ADDRESS_INPUT = re.compile(
    REQUEST_INPUT.pattern + r"|(?<![\w$])searchParams\b|\bnew\s+URLSearchParams\b"
)
REDIRECT_CALL = re.compile(
    r"(?<![\w$.])(?:(?:res|response|reply)(?:\s*\.\s*status\s*\([^()]*\))?"
    r"|NextResponse|Response)\s*\.\s*redirect\s*\("
    r"|(?<![\w$])location\s*\.\s*(?:assign|replace)\s*\("
)
LOCATION = re.compile(
    r"(?<![\w$.])(?<!const )(?<!let )(?<!var )(?:(?:window|document|self|top)\s*\.\s*)?"
    r"location(?:\s*\.\s*href)?\s*=(?!=)"
)
#: Calls that give back the same address.
KEEPING_CALL = re.compile(r"\b(?:decodeURIComponent|decodeURI|String|new\s+URL)(?=\s*\()")


def find(views: Views) -> Iterator[tuple[Rule, int]]:
    if "redirect" not in views.code and "location" not in views.code:
        return
    places: list[tuple[int, int, int]] = []
    calls = [
        *REDIRECT_CALL.finditer(views.code),
        *module_calls(views, "next/navigation", frozenset({"redirect", "permanentRedirect"})),
    ]
    for call in calls:
        span = call_arguments(views, call.end())
        arguments = split_values(views, *span) if span else []
        if arguments:  # `res.redirect(302, url)`: the address is the last one
            last = -1 if views.code[slice(*arguments[0])].strip().isdigit() else 0
            places.append((call.start(), *arguments[last]))
    for match in LOCATION.finditer(views.code):
        stop = re.compile(r"[;\n]").search(views.code, match.end())
        places.append((match.start(), match.end(), stop.start() if stop else len(views.code)))
    if not places:
        return

    names = input_names(views, ADDRESS_INPUT)
    if names:  # `const params = new URLSearchParams(...)`, `const next = params.get('next')`
        known = "|".join(map(re.escape, sorted(names)))
        names = names | input_names(
            views, re.compile(rf"(?<![\w$.])(?:{known})\s*\??\.\s*get\s*\(")
        )
    guarded = guarded_values(views)
    for position, start, end in places:
        text = views.text[start:end]
        if is_check(text) or _stays_in_site(views, start, end, names):
            continue
        code = KEEPING_CALL.sub(lambda m: " " * len(m.group(0)), with_templates(views, start, end))
        if carries_input(outside_calls(code), names, guarded, ADDRESS_INPUT):
            yield REDIRECT_RULE, position


def _stays_in_site(views: Views, start: int, end: int, names: set[str]) -> bool:
    """The address starts with something that the user does not choose: `/users/${id}`,
    `${APP_URL}/welcome?name=${name}`, `baseUrl + next`."""
    text = views.text[start:end].lstrip()
    if text[:1] in "'\"`" and text[:1]:
        inside = text[1:]
        if inside.startswith("${"):
            return not carries_input(inside[: inside.find("}")], names, source=ADDRESS_INPUT)
        return not inside.casefold().startswith("http") or bool(FIXED_HOST.match(text))
    first = re.split(r"\+", views.code[start:end], maxsplit=1)
    if len(first) == 2:
        return not carries_input(first[0], names, source=ADDRESS_INPUT)
    inner = re.match(r"new\s+URL\s*\(", text)
    if inner:  # `new URL('/login', req.url)`
        begin = views.text.index(text[:8], start) + inner.end()
        return _stays_in_site(views, begin, first_argument_end(views, begin, end), names)
    return False
