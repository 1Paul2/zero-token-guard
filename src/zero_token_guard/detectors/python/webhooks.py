"""Rules for webhooks that do not check who sends the message (#208).

- ZTG-PY-044 A view reads the body of the request, looks for an event of a payment provider in it
  (`checkout.session.completed`), and nothing in the file checks the signature. Flask, FastAPI,
  Django and Django REST framework.
- ZTG-PY-045 The same in a view with `webhook` in its name or address, for the events of any other
  provider. Medium severity: the sender may be a service of the same company.
"""

from __future__ import annotations

import ast
import re

from zero_token_guard.detectors.common.webhooks import PAYMENT_EVENT, WEBHOOK_PLACE
from zero_token_guard.detectors.python.checks import checks_sender
from zero_token_guard.detectors.python.context import Context
from zero_token_guard.detectors.python.nodes import name_chain, name_of
from zero_token_guard.detectors.python.rule import python_rule
from zero_token_guard.findings import Severity

Function = ast.FunctionDef | ast.AsyncFunctionDef

PAYMENT_RULE = python_rule(
    "ZTG-PY-044",
    "Payment webhook that does not check the signature",
    "CWE-345",
    "A08",
    "check the signature before you read the event, e.g. "
    "stripe.Webhook.construct_event(request.data, signature, WEBHOOK_SECRET)",
    "REST_Security_Cheat_Sheet",
)
WEBHOOK_RULE = python_rule(
    "ZTG-PY-045",
    "Webhook that does not check who sends the message",
    "CWE-345",
    "A08",
    "compare the signature of the provider with your own, made with hmac.new, using "
    "hmac.compare_digest",
    "REST_Security_Cheat_Sheet",
    severity=Severity.MEDIUM,
)
BODY = frozenset({"get_json", "json", "data", "get_data", "body", "POST"})
#: `event["type"]`, `payload.get("action")`
EVENT_FIELDS = frozenset({"type", "event", "action", "event_type", "event_name", "eventType"})
LOGIN = re.compile(r"login|current_?user|permission|is_authenticated|jwt|get_user", re.IGNORECASE)


def check_module(node: ast.Module, context: Context) -> None:
    views = [child for child in context.nodes if isinstance(child, Function)]
    found = [(view, body) for view in views if (body := _reads_body(view)) is not None]
    if not found or context.in_non_production_file() or checks_sender(context.nodes):
        return
    for view, body in found:
        compared = _compared_texts(view)
        if any(PAYMENT_EVENT.fullmatch(text) for text in compared):
            context.report(PAYMENT_RULE, body)
        elif compared and _is_webhook(view) and _reads_event(view):
            if not LOGIN.search(ast.unparse(view)):
                context.report(WEBHOOK_RULE, body)


def _reads_body(view: Function) -> ast.AST | None:
    """The first `request.get_json()` or `json.loads(request.body)` of the view, or its
    parameter in FastAPI (`event: dict`)."""
    for child in ast.walk(view):
        if isinstance(child, ast.Attribute) and child.attr in BODY:
            if name_chain(child)[-2:-1] == ["request"]:
                return child
    if any(name_of(getattr(d, "func", d)) in {"post", "api_route"} for d in view.decorator_list):
        for parameter in view.args.args:
            kind = parameter.annotation
            if kind is not None and ast.unparse(kind).startswith(("dict", "Dict")):
                return parameter
    return None


def _compared_texts(view: Function) -> set[str]:
    """The texts in `kind == "invoice.paid"`, `kind in ("invoice.paid", ...)` and `case "...":`."""
    places: list[ast.AST] = []
    for child in ast.walk(view):
        if isinstance(child, ast.Compare):
            places += [child.left, *child.comparators]
        elif isinstance(child, ast.MatchValue):
            places.append(child.value)
    return {
        node.value
        for place in places
        for node in ast.walk(place)
        if isinstance(node, ast.Constant) and isinstance(node.value, str)
    }


def _is_webhook(view: Function) -> bool:
    texts = [view.name]
    for decorator in view.decorator_list:
        arguments = decorator.args[:1] if isinstance(decorator, ast.Call) else []
        texts += [str(a.value) for a in arguments if isinstance(a, ast.Constant)]
    return any(WEBHOOK_PLACE.search(text) for text in texts)


def _reads_event(view: Function) -> bool:
    for child in ast.walk(view):
        if isinstance(child, ast.Subscript):
            field = child.slice
        elif isinstance(child, ast.Call) and name_of(child.func) == "get" and child.args:
            field = child.args[0]
        else:
            continue
        if isinstance(field, ast.Constant) and field.value in EVENT_FIELDS:
            return True
    return False
