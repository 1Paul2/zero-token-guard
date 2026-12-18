"""Input followed into the functions of the same file (#132).

`load(req.query.url)`, where `load` is a function of the file, gives input to its parameter. The
body of `load` is then checked again as if the parameter were input: a copy of the body, with
the imports of the file and `const address = req.query.address;` in front of it, goes through
the rules, and only the findings inside the body count.

The functions that an AI model can call (`tools.py`, #207) are checked in the same way, with the
arguments that the model writes as input, and they can pass them to a function of the file too.
"""

from __future__ import annotations

import itertools
import re
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from functools import partial

from zero_token_guard.detectors.common.views import (
    Views,
    call_arguments,
    skip_space,
    split_values,
)
from zero_token_guard.detectors.javascript.follow import names_at
from zero_token_guard.detectors.javascript.lexer import tokenize
from zero_token_guard.detectors.javascript.request import (
    REQUEST_INPUT,
    carries_input,
    input_names,
)
from zero_token_guard.detectors.javascript.tools import Tool, tools
from zero_token_guard.detectors.javascript.values import with_templates

#: `function load(address) {`, `async function load(address) {`.
DECLARED_FUNCTION = re.compile(r"(?<![\w$.])(?:async\s+)?function\s*\*?\s*(?P<name>[\w$]+)\s*\(")
#: `const load = async (address) => {`, `const load = function (address) {`.
ASSIGNED_FUNCTION = re.compile(
    r"(?<![\w$.])(?:const|let|var)\s+(?P<name>[\w$]+)\s*=\s*(?:async\s*)?(?:function\s*)?\("
)
#: A call of a named function, not of a method: `load(`, not `api.load(`.
CALL = re.compile(r"(?<![\w$.])([\w$]+)\s*\(")
IMPORT_LINE = re.compile(r"^[^\n]*(?:\brequire\s*\(|^\s*import\b)[^\n]*$", re.MULTILINE)
#: How many functions of a file are followed, so the time per edit stays the same.
MOST_HELPERS = 20
MOST_TOOLS = 40
#: The library checks the arguments of a tool with its schema, as Hono does with `valid`: a text
#: is never an object such as `{ $ne: null }`.
CHECKED_TYPE = "c.req.valid."


@dataclass(frozen=True)
class Helper:
    """A copy of the body of a function, with its parameters that get input declared first."""

    #: The function and the line of its call; "" and 0 for a function that an AI model calls.
    name: str
    call_line: int
    views: Views
    #: Where the body starts in the copy, and in the file.
    copy_start: int
    file_start: int
    length: int

    def file_offset(self, offset: int) -> int | None:
        """The offset in the file of a finding in the copy, or None outside of the body."""
        inside = offset - self.copy_start
        return self.file_start + inside if 0 <= inside < self.length else None


# Correccion - Poll: tambien revisa las funciones que puede llamar un modelo de IA (#207)
# Correccion - Poll: una segunda variable tambien lleva la entrada a una funcion (#260)
def helpers(views: Views, line_of) -> Iterator[Helper]:
    """The functions of the file that a call or an AI model gives input to. `line_of` turns an
    offset of the file into its line."""
    names = input_names(views)
    imports = "\n".join(match.group(0) for match in IMPORT_LINE.finditer(views.text))
    called_by_model: list[tuple[Tool, Callable[[int], set[str]]]] = []
    for tool in itertools.islice(tools(views), MOST_TOOLS):
        copy = _copy(views, imports, tool.names, tool.start, tool.end, source=CHECKED_TYPE)
        called_by_model.append((tool, partial(_names_in_copy, copy)))
        yield copy
    if not names and not called_by_model and not REQUEST_INPUT.search(views.code):
        return  # no input in the file: nothing to follow
    functions = list(_functions(views))
    calls: dict[str, list[int]] = {}
    for match in CALL.finditer(views.code):
        calls.setdefault(match.group(1), []).append(match.start())
    counts: dict[str, int] = {}
    for name, *_ in functions:
        counts[name] = counts.get(name, 0) + 1
    followed = 0
    for name, parameters, body_start, body_end in functions:
        if counts[name] > 1 or followed >= MOST_HELPERS:
            continue
        outside = [i for i in calls.get(name, []) if not body_start <= i < body_end]
        call = _call_with_input(views, outside, parameters, partial(names_at, views, url=True))
        for tool, names_of in called_by_model if call is None else ():
            inside = [i for i in outside if tool.start <= i < tool.end]
            call = call or _call_with_input(views, inside, parameters, names_of)
        if call is None:
            continue
        given, call_offset = call
        followed += 1
        yield _copy(views, imports, given, body_start, body_end, name, line_of(call_offset))


def _names_in_copy(copy: Helper, offset: int) -> set[str]:
    """The variables with input at an offset of the file that is inside of the copied body."""
    return names_at(copy.views, offset - copy.file_start + copy.copy_start, url=True)


def _copy(
    views: Views,
    imports: str,
    given: Iterable[str],
    start: int,
    end: int,
    name: str = "",
    call_line: int = 0,
    source: str = "req.query.",
) -> Helper:
    declarations = "".join(f"const {p} = {source}{p};\n" for p in sorted(given))
    prefix = imports + "\n" + declarations
    text = prefix + views.text[start:end]
    copy = Views.of(text, tokenize(text), views.path)
    return Helper(name, call_line, copy, len(prefix), start, end - start)


def _functions(views: Views) -> Iterator[tuple[str, list[str], int, int]]:
    """Each named function: its name, the names of its parameters and the span of its body."""
    for pattern in (DECLARED_FUNCTION, ASSIGNED_FUNCTION):
        for match in pattern.finditer(views.code):
            span = call_arguments(views, match.end())
            if span is None:
                continue
            after = skip_space(views.code, span[1] + 1)
            if views.code.startswith("=>", after):
                after = skip_space(views.code, after + 2)
            if not views.code.startswith("{", after):
                continue
            body = call_arguments(views, after + 1)
            if body is None:
                continue
            parameters = [
                views.code[start:end].split("=")[0].strip()
                for start, end in split_values(views, *span)
            ]
            names = [p if re.fullmatch(r"[\w$]+", p) else "" for p in parameters]
            yield match.group("name"), names, body[0], body[1]


def _call_with_input(
    views: Views, calls: list[int], parameters: list[str], names_of: Callable[[int], set[str]]
) -> tuple[set[str], int] | None:
    """The parameters that a call of the function gives input to. `calls` are the offsets of the
    calls of its name outside of its own body, and `names_of` gives the variables that carry
    input at one of them."""
    for offset in calls:
        if _is_definition(views, offset):
            continue
        span = call_arguments(views, views.code.index("(", offset) + 1)
        if span is None:
            continue
        names = names_of(offset)
        given = {
            parameter
            for parameter, (a, b) in zip(parameters, split_values(views, *span), strict=False)
            if parameter and carries_input(with_templates(views, a, b), names)
        }
        if given:
            return given, offset
    return None


def _is_definition(views: Views, i: int) -> bool:
    before = views.code[max(0, i - 40) : i]
    return (
        re.search(r"(?:function\s*\*?|(?:const|let|var)\s+[\w$]+\s*=\s*)\s*$", before) is not None
    )
