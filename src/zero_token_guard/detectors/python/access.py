"""Rules for who may use a route.

- ZTG-PY-043 A route that changes data (`POST`, `PUT`, `PATCH`, `DELETE`) or is under `/admin`,
  without a login check, in a file where other routes have one: `@login_required`,
  `@jwt_required()`, `Depends(get_current_user)`, `permission_classes`, `LoginRequiredMixin`,
  or a look at `current_user` in the body. Flask, FastAPI, Django and Django REST framework.
  Routes for logging in, signing up, webhooks and health checks are left out, and so are files
  that check the login for every route (`before_request`, `dependencies=[...]` of the router).
  Medium severity: the code alone does not show if the route is public on purpose.
"""

from __future__ import annotations

import ast
import re

from zero_token_guard.detectors.common.names import WORD, is_open_route, is_security_check
from zero_token_guard.detectors.python.context import Context
from zero_token_guard.detectors.python.nodes import keyword_value, name_chain, name_of
from zero_token_guard.detectors.python.rule import python_rule
from zero_token_guard.findings import Severity

Function = ast.FunctionDef | ast.AsyncFunctionDef

ROUTE_RULE = python_rule(
    "ZTG-PY-043",
    "Route that changes data without a login check",
    "CWE-306",
    "A07",
    "add the login check that the other routes of the file use, such as @login_required or "
    "Depends(get_current_user)",
    "Authentication_Cheat_Sheet",
    severity=Severity.MEDIUM,
)
CHANGES = frozenset({"POST", "PUT", "PATCH", "DELETE"})
METHOD_DECORATORS = frozenset({"get", "post", "put", "patch", "delete"})
ROUTE_DECORATORS = frozenset({"route", "api_route"}) | METHOD_DECORATORS
#: Django: `@require_POST`, `@require_http_methods(["POST"])`; Django REST: `@api_view(["POST"])`.
DJANGO_METHODS = {"require_POST": "POST", "require_GET": "GET", "require_safe": "GET"}
METHOD_LISTS = frozenset({"require_http_methods", "api_view"})
#: Decorators that check the login: `@login_required`, `@jwt_required()`, `@auth.login_required`,
#: `@permission_required(...)`, `@roles_required(...)`, `@user_passes_test(...)`.
LOGIN_DECORATOR = re.compile(
    r"login|auth|permission|jwt|token|admin|staff|superuser|user_passes_test|roles?_|requires?_"
    r"|protected|secured|verif|access|scope|guard|signed_in|logged",
    re.IGNORECASE,
)
#: Names in a view that show a check of the login: `current_user`, `request.user`.
LOGIN_NAME = re.compile(
    r"current_?user|is_authenticated|login|auth|jwt|permission|is_admin|is_staff|is_superuser"
    r"|principal|identity|api_?key|credential|bearer|logged",
    re.IGNORECASE,
)
DENIED = frozenset({401, 403})
DENIED_NAMES = re.compile(r"HTTP_40[13]_|UNAUTHORIZED|FORBIDDEN|PermissionDenied|Unauthorized")
#: Django REST framework and Django views that change data.
CHANGING_VIEWS = frozenset(
    {"ModelViewSet", "CreateAPIView", "UpdateAPIView", "DestroyAPIView", "ListCreateAPIView",
     "RetrieveUpdateAPIView", "RetrieveDestroyAPIView", "RetrieveUpdateDestroyAPIView",
     "CreateView", "UpdateView", "DeleteView", "FormView"}
)  # fmt: skip
CLASS_VIEWS = CHANGING_VIEWS | {
    "APIView", "GenericAPIView", "ViewSet", "GenericViewSet", "View", "MethodView", "Resource"
}  # fmt: skip
LOGIN_MIXINS = re.compile(r"LoginRequired|PermissionRequired|UserPassesTest|Staff|Superuser|Auth")
BEFORE_HOOKS = frozenset({"before_request", "before_app_request"})
CHANGING_METHODS = frozenset({"post", "put", "patch", "delete", "create", "update", "destroy"})


def check_module(node: ast.Module, context: Context) -> None:
    if context.in_non_production_file() or _checks_every_route(context):
        return
    views = [view for child in context.nodes if (view := _view(child)) is not None]
    if not any(protected for _, _, protected in views):
        return
    for child, changes, protected in views:
        if changes and not protected and not _open_on_purpose(child):
            context.report(ROUTE_RULE, child)


def _view(node: ast.AST) -> tuple[ast.AST, bool, bool] | None:
    """A route of the file: (the node, it changes data, it checks the login)."""
    if isinstance(node, Function):
        route = _route(node)
        if route is None:
            return None
        methods, path = route
        changes = bool(methods & CHANGES) or "admin" in _words(path)
        return node, changes, _checks_login(node)
    if isinstance(node, ast.ClassDef):
        bases = {name_of(base) for base in node.bases}
        if not bases & CLASS_VIEWS:
            return None
        methods = {child.name for child in node.body if isinstance(child, Function)}
        changes = bool(bases & CHANGING_VIEWS or methods & CHANGING_METHODS)
        return node, changes, _class_checks_login(node, bases)
    return None


def _route(node: Function) -> tuple[set[str], str] | None:
    """The methods and the address of a view, or None when it is not one."""
    methods: set[str] = set()
    path, found = "", False
    for decorator in node.decorator_list:
        call = decorator if isinstance(decorator, ast.Call) else None
        name = name_of(call.func if call else decorator)
        first = call.args[0] if call and call.args else None
        text = first.value if isinstance(first, ast.Constant) else None
        if call and name in ROUTE_DECORATORS and isinstance(call.func, ast.Attribute):
            if not isinstance(text, str):
                continue
            found, path = True, text
            if name in METHOD_DECORATORS:
                methods.add(name.upper())
            else:
                listed = keyword_value(call, "methods")
                methods |= _texts(listed) if listed is not None else {"GET"}
        elif name in DJANGO_METHODS:
            found = True
            methods.add(DJANGO_METHODS[name])
        elif call and name in METHOD_LISTS and call.args:
            found = True
            methods |= _texts(call.args[0])
    return (methods, path) if found else None


def _texts(node: ast.AST) -> set[str]:
    return {
        child.value.upper()
        for child in ast.walk(node)
        if isinstance(child, ast.Constant) and isinstance(child.value, str)
    }


def _checks_login(node: Function) -> bool:
    """A login decorator, a FastAPI dependency, or a check of the user in the body."""
    for decorator in node.decorator_list:
        name = name_of(decorator.func if isinstance(decorator, ast.Call) else decorator)
        if name in ROUTE_DECORATORS or name in DJANGO_METHODS or name in METHOD_LISTS:
            if isinstance(decorator, ast.Call) and _depends_on_login(decorator):
                return True
            continue
        if LOGIN_DECORATOR.search(ast.unparse(decorator)) or is_security_check(name):
            return True
    arguments = node.args
    for parameter in [*arguments.posonlyargs, *arguments.args, *arguments.kwonlyargs]:
        annotation = parameter.annotation
        if annotation is not None and (
            _depends_on_login(annotation) or LOGIN_NAME.search(ast.unparse(annotation))
        ):
            return True
        if re.fullmatch(r"current_\w*user|principal|auth\w*", parameter.arg):
            return True
    if any(_depends_on_login(default) for default in arguments.defaults + arguments.kw_defaults):
        return True
    parameters = {child.arg for child in ast.walk(arguments) if isinstance(child, ast.arg)}
    return any(_shows_login(child, parameters) for child in ast.walk(ast.Module(node.body, [])))


def _depends_on_login(node: ast.AST | None) -> bool:
    """`Depends(get_current_user)`, `Security(...)`, `dependencies=[Depends(verify_token)]`."""
    if node is None:
        return False
    for child in ast.walk(node):
        if not isinstance(child, ast.Call):
            continue
        name = name_of(child.func)
        if name == "Security":
            return True
        if name == "Depends" and child.args:
            target = ast.unparse(child.args[0])
            if LOGIN_NAME.search(target) or "user" in target.casefold():
                return True
    return False


def _shows_login(node: ast.AST, parameters: set[str]) -> bool:
    """`current_user`, `request.user`, `g.user`, `session["user_id"]`, `abort(403)`."""
    if isinstance(node, ast.Name | ast.Attribute):
        chain = name_chain(node)
        if isinstance(node, ast.Name) and node.id in parameters:
            return False
        name = name_of(node) or getattr(node, "id", "")
        if LOGIN_NAME.search(name) or DENIED_NAMES.search(name):
            return True
        return chain[-2:] in (["request", "user"], ["g", "user"])
    if isinstance(node, ast.Call):
        name = name_of(node.func)
        if is_security_check(name):
            return True
        codes = [*node.args, *(keyword.value for keyword in node.keywords)]
        return name in {"abort", "HTTPException"} and any(
            isinstance(code, ast.Constant) and code.value in DENIED for code in codes
        )
    if isinstance(node, ast.Subscript) and name_of(node.value) == "session":
        return "user" in ast.unparse(node.slice).casefold()
    return False


def _class_checks_login(node: ast.ClassDef, bases: set[str]) -> bool:
    """`permission_classes = [...]`, `get_permissions`, `LoginRequiredMixin`, a decorator."""
    if any(LOGIN_MIXINS.search(base) for base in bases) or node.decorator_list:
        return True
    for child in node.body:
        if isinstance(child, ast.Assign) and any(
            name_of(target) in {"permission_classes", "decorators"}
            or getattr(target, "id", "") in {"permission_classes", "decorators"}
            for target in child.targets
        ):
            return True
        if isinstance(child, Function) and (
            child.name in {"get_permissions", "dispatch", "has_permission"} or _checks_login(child)
        ):
            return True
    return False


def _checks_every_route(context: Context) -> bool:
    """`@app.before_request`, `@bp.before_app_request`, or `dependencies=[...]` of the router."""
    for child in context.nodes:
        if isinstance(child, Function) and any(
            "before" in name_of(d.func if isinstance(d, ast.Call) else d)
            for d in child.decorator_list
        ):
            return True
        if isinstance(child, ast.Call) and name_of(child.func) in BEFORE_HOOKS:
            return True
        if isinstance(child, ast.keyword) and child.arg == "dependencies":
            return True
    return False


def _open_on_purpose(node: ast.AST) -> bool:
    """`/login`, `def signup`, `/webhooks/stripe`, `/health`."""
    texts = [getattr(node, "name", "")]
    if isinstance(node, Function):
        route = _route(node)
        texts.append(route[1] if route else "")
    return is_open_route(" ".join(texts))


def _words(text: str) -> list[str]:
    return [word.casefold() for word in WORD.findall(text)]
