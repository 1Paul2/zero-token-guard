"""Which values of a file are checked before they are used.

    const target = new URL(req.query.url);
    if (!ALLOWED_HOSTS.includes(target.hostname)) return res.sendStatus(400);
    const answer = await fetch(target);

Here `target` is checked, and `req.query.url` too, because `target` comes from it. A value that
is checked anywhere in the file counts as checked.
"""

from __future__ import annotations

import re

from zero_token_guard.detectors.common.views import Views, call_arguments
from zero_token_guard.detectors.javascript.values import CHAIN, with_templates

CONDITION = re.compile(r"\b(?:if|while)\s*\(")
DECLARATION = re.compile(r"\b(?:const|let|var)\s+(?P<name>[\w$]+)[^=;\n]*=(?!=)(?P<value>[^;\n]+)")
#: A condition that says if the value is accepted: a list, a function that validates, or the
#: server of an address. `url.startsWith('https://')` does not say anything about the server.
CHECK = re.compile(
    r"allow|valid|safe|trust|permit|authoriz|whitelist|check|verif|block|deny|inside|within"
    r"|\.\s*(?:includes|has|hostname|host|origin)\b"
    r"|\.\s*startsWith\s*\((?!\s*['\"`]https?(?::/{0,2})?['\"`])",
    re.IGNORECASE,
)
#: `validateUrl(url);`, which throws an error.
CHECK_STATEMENT = re.compile(
    r"(?:^|[;{}])[ \t]*(?:await\s+)?(?:[\w$]+\s*\.\s*)*"
    r"(?:assert|check|validate|verify|ensure)[\w$]*\s*\(",
    re.MULTILINE,
)
#: Parts of a name that are not the value: `target.hostname`, `next.startsWith(...)`.
LAST_PART = re.compile(
    r"\s*\??\.\s*(?:hostname|host|origin|protocol|pathname|startsWith|includes|has|toString|some)$"
)


def is_check(text: str) -> bool:
    """`next.startsWith('/') ? next : '/'`, `ALLOWED.includes(next) && next`."""
    return bool(re.search(r"\?(?!\.)|&&", text)) and bool(CHECK.search(text))


def guarded_values(views: Views) -> set[str]:
    """Variables and fields, without spaces: `target`, `req.query.url`."""
    if "guarded" not in views.known:
        views.known["guarded"] = _guarded_values(views)
    return views.known["guarded"]


def _guarded_values(views: Views) -> set[str]:
    found: set[str] = set()
    for match in CONDITION.finditer(views.code):
        span = call_arguments(views, match.end())
        if span and CHECK.search(views.text[slice(*span)]):
            found |= _names(views.code[slice(*span)])
    for match in CHECK_STATEMENT.finditer(views.code):
        span = call_arguments(views, match.end())
        if span:
            found |= _names(views.code[slice(*span)])
    if found:
        # What a checked value comes from is checked too.
        code = with_templates(views, 0, len(views.code))
        sources = {m.group("name"): m.group("value") for m in DECLARATION.finditer(code)}
        pending = list(found)
        while pending:
            more = _names(sources.get(pending.pop(), "")) - found
            pending += more
            found |= more
    return found


def _names(code: str) -> set[str]:
    chains = (LAST_PART.sub("", match.group(0)) for match in CHAIN.finditer(code))
    return {re.sub(r"\s+|\?", "", chain) for chain in chains}
