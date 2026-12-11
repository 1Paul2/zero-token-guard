"""Rules for who may use a route.

- ZTG-JS-044 A route that changes data (`post`, `put`, `patch`, `delete`, `all`) or is under
  `/admin`, without a login check, in a file where other routes have one. In Express, a check is
  a middleware with a name such as `requireAuth`, `passport.authenticate(...)` or `isAdmin`, or a
  look at `req.user` in the handler; a check in `app.use(...)` covers the whole file. In a
  Next.js `route.ts`, a check is a call such as `auth()` or `getServerSession()` in the handler.
  Routes for logging in, signing up, webhooks and health checks are left out. Medium severity:
  the code alone does not show if the route is public on purpose.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from zero_token_guard.detectors.common.files import for_development
from zero_token_guard.detectors.common.names import WORD, is_open_route
from zero_token_guard.detectors.common.views import Views, call_arguments, split_values
from zero_token_guard.detectors.javascript.rule import js_rule
from zero_token_guard.findings import Severity
from zero_token_guard.rules import Rule

ROUTE_RULE = js_rule(
    "ZTG-JS-044",
    "Route that changes data without a login check",
    "CWE-306",
    "A07",
    "add the login middleware that the other routes of the file use: "
    "app.delete('/posts/:id', requireAuth, deletePost)",
    "Authentication_Cheat_Sheet",
    severity=Severity.MEDIUM,
)
SERVER = re.compile(r"\bexpress\b|\bRouter\s*\(|\bkoa-router\b|@koa/router|\bfastify\b")
ROUTE = re.compile(
    r"(?<![\w$.])(?P<owner>[\w$]+)\s*\.\s*(?P<method>get|post|put|patch|delete|all)\s*\("
)
#: Objects that send requests instead of answering them: `axios.post('/api/x', data)`.
CLIENTS = frozenset(
    {"axios", "http", "https", "request", "superagent", "client", "api", "fetch", "ky", "got",
     "instance", "agent", "cy", "nock", "mock", "server", "cache", "map", "store"}
)  # fmt: skip
CHANGES = frozenset({"post", "put", "patch", "delete", "all"})
#: Middleware that checks the login: `requireAuth`, `passport.authenticate('jwt')`, `isAdmin`.
LOGIN_MIDDLEWARE = re.compile(
    r"auth|login|jwt|token|passport|ensure|requir|protect|verif|admin|permission|role|guard"
    r"|session|acl|secur|logged|check|allow|restrict|scope|api_?key|bearer|isUser|signed",
    re.IGNORECASE,
)
#: A check of the login inside the handler.
LOGIN_IN_BODY = re.compile(
    r"\breq\s*\.\s*(?:user|auth|isAuthenticated)\b|\breq\s*\.\s*session\s*\.\s*user"
    r"|\bjwt\s*\.\s*verify\b|\bverify\w*Token\b|\bgetServerSession\b|\bgetToken\b"
    r"|\bcurrentUser\b|\bauth\s*\(\s*\)|\bgetAuth\b|\bgetSession\b|\bgetUser\b|\bvalidateRequest\b"
    r"|\b40[13]\b|\bunauthori[sz]ed\b|\bforbidden\b",
    re.IGNORECASE,
)
GUARD = re.compile(r"(?<![\w$])[\w$]+\s*\.\s*(?:use|all)\s*\(")
NEXT_HANDLER = re.compile(
    r"\bexport\s+(?:async\s+)?function\s+(?P<method>GET|POST|PUT|PATCH|DELETE)\s*\("
    r"|\bexport\s+const\s+(?P<constant>GET|POST|PUT|PATCH|DELETE)\s*=\s*"
)


def find(views: Views) -> Iterator[tuple[Rule, int]]:
    if for_development(views.path):
        return
    if views.path.stem == "route":
        yield from _next_handlers(views)
    elif SERVER.search(views.code):
        yield from _express_routes(views)


def _express_routes(views: Views) -> Iterator[tuple[Rule, int]]:
    if _guards_every_route(views):
        return
    routes = []
    for match in ROUTE.finditer(views.code):
        if match.group("owner") in CLIENTS:
            continue
        span = call_arguments(views, match.end())
        arguments = split_values(views, *span) if span else []
        literal = views.literal_at(arguments[0][0]) if len(arguments) > 1 else None
        if literal is None or not views.text[arguments[0][0] + 1 :].startswith("/"):
            continue
        path = views.text[slice(*arguments[0])]
        middleware = " ".join(views.text[slice(*a)] for a in arguments[1:-1])
        handler = views.text[slice(*arguments[-1])]
        protected = bool(LOGIN_MIDDLEWARE.search(middleware) or LOGIN_IN_BODY.search(handler))
        changes = match.group("method") in CHANGES or "admin" in _words(path)
        routes.append((match.start(), changes, protected, path + " " + _name(handler)))
    if not any(protected for _, _, protected, _ in routes):
        return
    for start, changes, protected, words in routes:
        if changes and not protected and not is_open_route(words):
            yield ROUTE_RULE, start


def _guards_every_route(views: Views) -> bool:
    """`app.use(requireAuth)`, `router.use(passport.authenticate('jwt'))`, `app.all('*', auth)`."""
    for match in GUARD.finditer(views.code):
        span = call_arguments(views, match.end())
        if span is None:
            continue
        arguments = split_values(views, *span)
        names = [views.text[slice(*a)] for a in arguments if not views.literal_at(a[0])]
        if any(LOGIN_MIDDLEWARE.search(name) and len(name) < 80 for name in names):
            return True
    return False


def _next_handlers(views: Views) -> Iterator[tuple[Rule, int]]:
    handlers = []
    for match in NEXT_HANDLER.finditer(views.code):
        method = match.group("method") or match.group("constant")
        if match.group("constant"):
            wrapper = re.match(r"\s*([\w$.]+)\s*\(", views.code[match.end() :])
            if wrapper and LOGIN_MIDDLEWARE.search(wrapper.group(1)):
                handlers.append((match.start(), method, True))
                continue
        brace = views.code.find("{", match.end())
        span = call_arguments(views, brace + 1) if brace >= 0 else None
        body = views.text[slice(*span)] if span else ""
        handlers.append((match.start(), method, bool(LOGIN_IN_BODY.search(body))))
    if not any(protected for _, _, protected in handlers):
        return
    if is_open_route(" ".join(views.path.parts[-4:])):
        return
    for start, method, protected in handlers:
        if method != "GET" and not protected:
            yield ROUTE_RULE, start


def _name(handler: str) -> str:
    """`deletePost` or `posts.remove` for a named handler, nothing for a function written there."""
    return handler.strip() if re.fullmatch(r"[\w$.]+", handler.strip()) else ""


def _words(text: str) -> list[str]:
    return [word.casefold() for word in WORD.findall(text)]
