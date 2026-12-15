"""A rule for regular expressions written in the code that can block the program (#221).

- ZTG-PY-054 An expression such as `^(\\w+\\s?)*$`, which takes a time that doubles with each
  letter of some texts, used on input: `re.match(PATTERN, request.args["q"])`, or `match` of an
  expression made with `re.compile`. `common/regexes.py` says which expressions are slow. A value
  whose length is checked first, or cut (`text[:100]`), is accepted.
"""

from __future__ import annotations

import ast

from zero_token_guard.detectors.common.regexes import is_slow
from zero_token_guard.detectors.python.context import Context
from zero_token_guard.detectors.python.injection import REGEX_FUNCTIONS
from zero_token_guard.detectors.python.nodes import keyword_value, name_of, owner_of
from zero_token_guard.detectors.python.rule import python_rule

SLOW_RULE = python_rule(
    "ZTG-PY-054",
    "Regular expression that can block the program",
    "CWE-1333",
    "A05",
    "do not put a repetition inside another one, as in (a+)+, and limit the length of the text "
    "before you search in it",
    "Denial_of_Service_Cheat_Sheet",
)


def check_call(node: ast.Call, name: str, owner: str, context: Context) -> None:
    if name not in REGEX_FUNCTIONS - {"compile"} or not node.args:
        return
    position = 1 if name in {"sub", "subn"} else 0
    if owner in {"re", "regex"}:
        expression, position = node, position + 1
    else:  # `WORDS.match(text)`, where `WORDS = re.compile(...)`
        made = node.func.value if isinstance(node.func, ast.Attribute) else None
        if isinstance(made, ast.Name):
            values = context.values_of(made.id)
            made = values[0] if len(values) == 1 else None
        if not isinstance(made, ast.Call) or owner_of(made.func) not in {"re", "regex"}:
            return
        expression = made
    text = node.args[position] if len(node.args) > position else keyword_value(node, "string")
    if text is None or not context.from_request(text) or _is_short(text, context):
        return
    pattern = _constant(expression.args[0] if expression.args else None, context)
    options = {name_of(child) for child in ast.walk(expression)}
    if not pattern or options & {"VERBOSE", "X"}:
        return
    if is_slow(pattern, bool(options & {"IGNORECASE", "I"}), name == "fullmatch"):
        context.report(SLOW_RULE, node)


def _constant(node: ast.AST | None, context: Context) -> str:
    if isinstance(node, ast.Name):
        values = context.values_of(node.id)
        node = values[0] if len(values) == 1 else None
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return ""


def _is_short(text: ast.expr, context: Context) -> bool:
    """`text[:100]`, or the function looks at `len(text)` first."""
    if any(isinstance(child, ast.Slice) and child.upper for child in ast.walk(text)):
        return True
    function = context.scopes[-1].function
    tests = [
        child for child in ast.walk(function) if isinstance(child, ast.Compare)
    ] if function is not None else []  # fmt: skip
    written = ast.unparse(text)
    return any(
        isinstance(call, ast.Call)
        and name_of(call.func) == "len"
        and call.args
        and ast.unparse(call.args[0]) == written
        for test in tests
        for call in ast.walk(test)
    )
