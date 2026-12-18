"""Rules for webhooks that do not check who sends the message (#208).

- ZTG-JS-046 The program reads the body of a request, looks for an event of a payment provider in
  it (`checkout.session.completed`), and nothing in the file checks the signature.
- ZTG-JS-047 The same in a file or an address with `webhook` in its name, for the events of any
  other provider. Medium severity: the sender may be a service of the same company.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from zero_token_guard.detectors.common.files import for_development
from zero_token_guard.detectors.common.views import Views, call_arguments
from zero_token_guard.detectors.common.webhooks import CHECK, PAYMENT_EVENT, WEBHOOK_PLACE
from zero_token_guard.detectors.javascript.rule import js_rule
from zero_token_guard.findings import Severity
from zero_token_guard.rules import Rule

PAYMENT_RULE = js_rule(
    "ZTG-JS-046",
    "Payment webhook that does not check the signature",
    "CWE-345",
    "A08",
    "check the signature before you read the event, e.g. "
    "stripe.webhooks.constructEvent(await request.text(), signature, WEBHOOK_SECRET)",
    "REST_Security_Cheat_Sheet",
)
WEBHOOK_RULE = js_rule(
    "ZTG-JS-047",
    "Webhook that does not check who sends the message",
    "CWE-345",
    "A08",
    "compare the signature of the provider with your own, made with crypto.createHmac, using "
    "crypto.timingSafeEqual",
    "REST_Security_Cheat_Sheet",
    severity=Severity.MEDIUM,
)
BODY = re.compile(
    r"(?<![\w$.])(?:(?:req|request)\s*\.\s*(?:body\b|json\s*\(|text\s*\()"
    r"|(?:c|ctx|context)\s*\.\s*(?:req\s*\.\s*(?:json|text)\s*\(|request\s*\.\s*body\b))"
)
#: `=== 'invoice.paid'` and `case 'invoice.paid':`
COMPARED = re.compile(r"(?:===?|\bcase)\s*$")
#: `event.type`, `body.action`, `payload.event`
EVENT_FIELD = re.compile(
    r"(?<![\w$.])(?:(?:req|request)\s*\.\s*)?(?:event|evt|payload|body|message|data)\s*\.\s*"
    r"(?:type|event|action|event_?type|event_?name)\b",
    re.IGNORECASE,
)
ROUTE = re.compile(r"(?<![\w$.])[\w$]+\s*\.\s*(?:post|all)\s*\(\s*(?=['\"`])")
#: The page where the users of the site write down their own webhooks needs a login.
LOGIN = re.compile(
    r"\bgetServerSession\b|\bauth\s*\(|\bgetSession\b|\bgetUser\b|\bcurrentUser\b|\bsession\b"
    r"|\breq\s*\.\s*user\b|\bwith(?:Auth|Workspace|Session)\w*|\brequire\w*Auth\w*",
)


def find(views: Views) -> Iterator[tuple[Rule, int]]:
    reads = [match.start() for match in BODY.finditer(views.code)]
    if not reads or for_development(views.path) or CHECK.search(views.text):
        return
    for token in views.tokens:
        if token.kind != "string" or not COMPARED.search(views.code, 0, token.start):
            continue
        before = [start for start in reads if start < token.start]
        if before and PAYMENT_EVENT.fullmatch(views.text[token.start + 1 : token.end - 1]):
            yield PAYMENT_RULE, before[-1]
            return
    for start, end in _webhooks(views):
        body = BODY.search(views.code, start, end)
        if body and EVENT_FIELD.search(views.code, start, end):
            if not LOGIN.search(views.code, start, end):
                yield WEBHOOK_RULE, body.start()


def _webhooks(views: Views) -> Iterator[tuple[int, int]]:
    """The code that answers a webhook: the whole file, or one route of it."""
    routes = list(ROUTE.finditer(views.code))
    if not routes and WEBHOOK_PLACE.search("/".join(views.path.parts[-4:])):
        yield 0, len(views.code)
    for route in routes:
        literal = views.literal_at(route.end())
        span = call_arguments(views, route.end())
        if literal and span and WEBHOOK_PLACE.search(views.text[literal.start : literal.end]):
            yield span
