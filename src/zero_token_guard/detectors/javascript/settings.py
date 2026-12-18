"""Rules for small options that show more than they should (#214). Medium severity.

- ZTG-JS-051 A GraphQL server that describes its whole API to anyone:
  `new ApolloServer({ introspection: true })`.
- ZTG-JS-052 A Next.js site that publishes its original code: `productionBrowserSourceMaps: true`.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from zero_token_guard.detectors.common.files import for_development
from zero_token_guard.detectors.common.views import Views, call_arguments
from zero_token_guard.detectors.javascript.rule import js_rule
from zero_token_guard.findings import Severity
from zero_token_guard.rules import Rule

INTROSPECTION_RULE = js_rule(
    "ZTG-JS-051",
    "GraphQL server that describes its whole API",
    "CWE-200",
    "A01",
    'turn it on only to develop: introspection: process.env.NODE_ENV !== "production"',
    "GraphQL_Cheat_Sheet",
    severity=Severity.MEDIUM,
)
SOURCE_MAPS_RULE = js_rule(
    "ZTG-JS-052",
    "Original code published with the site",
    "CWE-540",
    "A01",
    "remove productionBrowserSourceMaps, or send the maps only to your error service",
    "Attack_Surface_Analysis_Cheat_Sheet",
    severity=Severity.MEDIUM,
)
#: `new ApolloServer({ ... })`, also with a type: `new ApolloServer<Context>({ ... })`.
APOLLO = re.compile(r"\bnew\s+ApolloServer\s*(?:<[^()]*>)?\s*\(")
INTROSPECTION = re.compile(r"(?<![\w$.])introspection\s*:\s*true\b")
SOURCE_MAPS = re.compile(r"(?<![\w$.])productionBrowserSourceMaps\s*:\s*true\b(?!\s*[&|?])")


def find(views: Views) -> Iterator[tuple[Rule, int]]:
    if for_development(views.path):
        return
    for server in APOLLO.finditer(views.code):
        span = call_arguments(views, server.end())
        option = INTROSPECTION.search(views.code, *span) if span else None
        if option:
            yield INTROSPECTION_RULE, option.start()
    for match in SOURCE_MAPS.finditer(views.code):
        yield SOURCE_MAPS_RULE, match.start()
