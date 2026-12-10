"""Rules for HTML written by the program.

- ZTG-PY-012 HTML with request data that nobody escaped, in the answer of a view
  (`return f"<h1>{name}</h1>"`, `HttpResponse("<b>" + request.GET["q"])`) or marked as safe
  (`mark_safe`, `Markup`); and Jinja2 without `autoescape` in a web application.
"""

from __future__ import annotations

import ast
import re

from zero_token_guard.detectors.python.context import Context
from zero_token_guard.detectors.python.nodes import is_constant, keyword_value, name_of
from zero_token_guard.detectors.python.rule import python_rule

XSS_RULE = python_rule(
    "ZTG-PY-012",
    "Cross-site scripting (HTML with request data)",
    "CWE-79",
    "A05",
    "use a template (render_template, render), or escape each value: markupsafe.escape in "
    "Flask, format_html in Django",
    "Cross_Site_Scripting_Prevention_Cheat_Sheet",
)

#: Answers that are HTML unless another type is given, and text that a template will not escape.
HTML_CALLS = frozenset({"HttpResponse", "HTMLResponse", "mark_safe", "Markup", "SafeString"})
#: Answers that are often something else (JSON, a file), so the text must have a tag.
ANSWER_CALLS = frozenset({"make_response", "Response"})
TYPE_OPTIONS = ("content_type", "mimetype", "media_type")
HTML_TAG = re.compile(r"<[a-zA-Z!/]")
WEB_FRAMEWORKS = frozenset({"flask", "django", "fastapi", "starlette", "bottle", "aiohttp"})


def check_call(node: ast.Call, name: str, owner: str, context: Context) -> None:
    if name in HTML_CALLS or name in ANSWER_CALLS:
        text = node.args[0] if node.args else keyword_value(node, "content")
        if text is not None and not _another_type(node) and context.from_request(text):
            if name in HTML_CALLS or _has_tags(text, context):
                context.report(XSS_RULE, node)

    if name == "Environment" and (owner == "jinja2" or _from_jinja(owner, context)):
        # Without a web framework it may write code or text files, where escaping would be wrong.
        option = keyword_value(node, "autoescape")
        if context.modules & WEB_FRAMEWORKS and (option is None or is_constant(option, False)):
            if not any(keyword.arg is None for keyword in node.keywords):  # `**options`
                context.report(XSS_RULE, node)


def check_return(node: ast.Return, context: Context) -> None:
    value = node.value
    if isinstance(value, ast.Tuple) and value.elts:  # `return body, 404`
        value = value.elts[0]
    if value is None or isinstance(value, ast.Call) and name_of(value.func) != "format":
        return  # a call is checked on its own
    if _answers_html(context) and _has_tags(value, context) and context.from_request(value):
        context.report(XSS_RULE, node)


def check_assignment(node: ast.Assign, target: ast.expr, context: Context) -> None:
    """`app.jinja_env.autoescape = False`."""
    if isinstance(target, ast.Attribute) and target.attr == "autoescape":
        if name_of(target.value) == "jinja_env" and is_constant(node.value, False):
            context.report(XSS_RULE, node)


def _from_jinja(owner: str, context: Context) -> bool:
    return not owner and "jinja2" in context.modules


def _another_type(node: ast.Call) -> bool:
    """`HttpResponse(text, content_type="text/plain")`."""
    for option in TYPE_OPTIONS:
        value = keyword_value(node, option)
        if value is not None:
            return not (isinstance(value, ast.Constant) and "html" in str(value.value))
    return False


def _has_tags(node: ast.AST, context: Context) -> bool:
    return bool(HTML_TAG.search(context.constant_text(node)))


def _answers_html(context: Context) -> bool:
    """The text that the current function returns is sent as HTML: a Flask view, or a FastAPI
    one with `response_class=HTMLResponse`."""
    function = context.scopes[-1].function
    for decorator in getattr(function, "decorator_list", []):
        if not isinstance(decorator, ast.Call):
            continue
        if name_of(keyword_value(decorator, "response_class") or decorator) == "HTMLResponse":
            return True
        if "flask" in context.modules and name_of(decorator.func) in {
            "route", "get", "post", "put", "patch", "delete",
        }:  # fmt: skip
            return True
    return False
