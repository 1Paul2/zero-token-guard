"""Which values of a function are checked before they are used.

    host = urlparse(url).hostname
    if host not in ALLOWED_HOSTS:
        abort(400)
    requests.get(url)

Here `host` is checked, and `url` too, because `host` comes from it. The order of the lines is
not followed: a value that is checked anywhere in the function counts as checked.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterable

from zero_token_guard.detectors.common.webhooks import CHECK
from zero_token_guard.detectors.python.nodes import name_chain, name_of

#: Names of functions and of lists that decide if a value is accepted.
CHECK_WORDS = re.compile(
    r"allow|valid|safe|trust|permit|whitelist|check|verif|relative_to|commonpath|block|deny",
    re.IGNORECASE,
)
#: Parts of a URL that say where it goes.
HOST_PARTS = frozenset({"hostname", "netloc"})
#: `url.startswith("https://")` does not say anything about the host.
WITHOUT_HOST = re.compile(r"^(?:https?(?::/{0,2})?)?$", re.IGNORECASE)


def dotted(node: ast.AST) -> str:
    """`body.url` -> "body.url"; "" for anything that is not a name or its attributes."""
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name):
        return ""
    return ".".join([node.id, *reversed(parts)])


def checked_names(function: ast.AST | None) -> set[str]:
    """Variables, parameters and attributes (`body.url`) that the function checks."""
    if function is None:
        return set()
    sources: dict[str, set[str]] = {}
    found: set[str] = set()
    for node in ast.walk(function):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    sources.setdefault(target.id, set()).update(_mentioned(node.value))
        elif isinstance(node, ast.If | ast.While | ast.Assert | ast.IfExp):
            found |= _names_in_test(node.test)
        elif isinstance(node, ast.Expr):  # `validate_url(url)`, which raises an error
            call = node.value.value if isinstance(node.value, ast.Await) else node.value
            if isinstance(call, ast.Call) and CHECK_WORDS.search(name_of(call.func)):
                found |= _mentioned(*call.args)

    # What a checked value comes from is checked too.
    pending = list(found)
    while pending:
        name = pending.pop()
        start = name.split(".")[0]
        more = sources.get(start, set()) | ({start} if start in sources else set())
        pending += more - found
        found |= more
    return found


def _names_in_test(test: ast.AST) -> set[str]:
    found: set[str] = set()
    for node in ast.walk(test):
        if isinstance(node, ast.Compare):
            if isinstance(node.ops[0], ast.In | ast.NotIn):
                found |= _mentioned(node.left)
        elif isinstance(node, ast.Attribute) and node.attr in HOST_PARTS:
            found |= _mentioned(node.value)  # `if urlparse(url).netloc:`
        elif isinstance(node, ast.Call):
            if CHECK_WORDS.search(name_of(node.func)) or _known_start(node):
                found |= _mentioned(node)
    return found


def _known_start(node: ast.Call) -> bool:
    """`path.startswith(FOLDER)`, `url.startswith("https://api.example.com/")`."""
    if name_of(node.func) != "startswith" or not node.args:
        return False
    start = node.args[0]
    return not (isinstance(start, ast.Constant) and WITHOUT_HOST.match(str(start.value)))


def _mentioned(*nodes: ast.AST) -> set[str]:
    """`urlparse(body.url).hostname` -> {"body.url"}. The functions are left out."""
    found: set[str] = set()
    pending: list[ast.AST] = list(nodes)
    while pending:
        node = pending.pop()
        name = dotted(node)
        if name:
            found.add(name)
        elif isinstance(node, ast.Call):
            pending += [*node.args, *(keyword.value for keyword in node.keywords)]
            if isinstance(node.func, ast.Attribute):
                pending.append(node.func.value)
        else:
            pending += ast.iter_child_nodes(node)
    return found


def checks_sender(nodes: Iterable[ast.AST]) -> bool:
    """A name or a short text in this code shows that it checks who sends a webhook: the
    signature of the message, or a secret shared with the provider."""
    for node in nodes:
        text = ""
        if isinstance(node, ast.Attribute):
            text = ".".join(name_chain(node)[-2:]) or node.attr
        elif isinstance(node, ast.Name):
            text = node.id
        elif isinstance(node, ast.arg | ast.keyword):
            text = node.arg or ""
        elif isinstance(node, ast.alias | ast.FunctionDef | ast.AsyncFunctionDef):
            text = node.name
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            text = node.value if " " not in node.value.strip() else ""
        if text and CHECK.search(text):
            return True
    return False
