"""Input followed into the functions of the same file (#132).

`load(req.query.url)`, where `load` is a function of the file, gives input to its parameter. The
body of `load` is then checked again as if the parameter were input: a copy of the body, with
the imports of the file and `const address = req.query.address;` in front of it, goes through
the rules, and only the findings inside the body count.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass

from zero_token_guard.detectors.common.views import (
    Views,
    call_arguments,
    skip_space,
    split_values,
)
from zero_token_guard.detectors.javascript.lexer import tokenize
from zero_token_guard.detectors.javascript.request import (
    REQUEST_INPUT,
    carries_input,
    input_names,
)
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


@dataclass(frozen=True)
class Helper:
    """A copy of the body of a function, with its parameters that get input declared first."""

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


def helpers(views: Views, line_of) -> Iterator[Helper]:
    """The functions of the file that a call gives input to. `line_of` turns an offset of the
    file into its line."""
    names = input_names(views)
    if not names and not REQUEST_INPUT.search(views.code):
        return  # no input in the file: nothing to follow
    functions = list(_functions(views))
    calls: dict[str, list[int]] = {}
    for match in CALL.finditer(views.code):
        calls.setdefault(match.group(1), []).append(match.start())
    counts: dict[str, int] = {}
    for name, *_ in functions:
        counts[name] = counts.get(name, 0) + 1
    imports = "\n".join(match.group(0) for match in IMPORT_LINE.finditer(views.text))
    followed = 0
    for name, parameters, body_start, body_end in functions:
        if counts[name] > 1 or followed >= MOST_HELPERS:
            continue
        call = _call_with_input(views, calls.get(name, []), parameters, names, body_start, body_end)
        if call is None:
            continue
        given, call_offset = call
        followed += 1
        declarations = "".join(f"const {p} = req.query.{p};\n" for p in sorted(given))
        prefix = imports + "\n" + declarations
        body = views.text[body_start:body_end]
        text = prefix + body
        copy = Views.of(text, tokenize(text), views.path)
        yield Helper(name, line_of(call_offset), copy, len(prefix), body_start, len(body))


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
    views: Views, calls: list[int], parameters: list[str], names: set[str], start: int, end: int
) -> tuple[set[str], int] | None:
    """The parameters that a call of the function outside of its own body gives input to.
    `calls` are the offsets of the calls of its name."""
    for offset in calls:
        if start <= offset < end or _is_definition(views, offset):
            continue
        span = call_arguments(views, views.code.index("(", offset) + 1)
        if span is None:
            continue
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
