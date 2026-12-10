"""Rules for encryption and certificates.

- ZTG-JS-005 TLS checks off: `rejectUnauthorized: false`, `NODE_TLS_REJECT_UNAUTHORIZED=0`.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from zero_token_guard.detectors.common.views import Views
from zero_token_guard.detectors.javascript.rule import js_rule
from zero_token_guard.rules import Rule

TLS_RULE = js_rule(
    "ZTG-JS-005",
    "TLS certificate verification disabled",
    "CWE-295",
    "A07",
    "keep rejectUnauthorized: true; pass a private CA with the ca option instead",
    "Transport_Layer_Security_Cheat_Sheet",
)

TLS_OFF = re.compile(
    r"\brejectUnauthorized\s*:\s*false\b"
    r"|NODE_TLS_REJECT_UNAUTHORIZED['\"]?\s*\]?\s*=\s*['\"]?0\b"
    r"|NODE_TLS_REJECT_UNAUTHORIZED=0"
)


def find(views: Views) -> Iterator[tuple[Rule, int]]:
    for match in TLS_OFF.finditer(views.text):
        yield TLS_RULE, match.start()
