"""Input followed into a second variable (#260).

    const { name } = req.query;
    const full = path.join(FOLDER, name);
    res.send(fs.readFileSync(full));

`full` carries what the client wrote in `name`. It is followed through `path.join`, `new URL`,
templates and `+`, up to three steps. Any other function counts as a check, and so does a check
of any of the variables on the way.

`name` and `full` are common names, so a second variable only counts inside of the block where
it is declared, and only if the first one is declared in a block around it.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from zero_token_guard.detectors.common.views import Views, blank_brackets
from zero_token_guard.detectors.javascript.checks import guarded_values, is_check
from zero_token_guard.detectors.javascript.request import (
    DECLARATION,
    FIXED_HOST,
    PATH_CHECK,
    REQUEST_INPUT,
    carries_input,
    checked_values,
    declared_names,
    framework_inputs,
    host_is_fixed,
    input_names,
)
from zero_token_guard.detectors.javascript.values import outside_calls, with_templates

STEPS = 3
#: `const full = `, `let target: string = `.
SECOND = re.compile(r"\b(?:const|let|var)\s+(?P<name>[\w$]+)\s*(?::[^=;\n]+)?=(?![=>])\s*")
#: Functions whose result still says what the input says.
SAME_TEXT = re.compile(
    r"(?<![\w$.])(?:(?:path|posix|win32)\s*\.\s*(?:(?:posix|win32)\s*\.\s*)?)?"
    r"(?:join|resolve|normalize)\s*(?=\()"
    r"|(?<![\w$.])(?:String|decodeURI|decodeURIComponent|fileURLToPath|new\s+URL)\s*(?=\()"
)
#: `new URL("/users", BASE)`, `new URL("https://api.example.com/users/" + id)`.
FIXED_URL = re.compile(r"""^\s*new\s+URL\s*\(\s*['"`](?:/(?!/)|[a-z][a-z0-9+.\-]*://[^/'"`$]+/)""")
#: An address of the same site: `/api/orders/${id}`.
OWN_SITE = re.compile(r"""^\s*['"`]/(?!/)""")
#: A URL that starts with a value of the program: `${API}/users/${id}`, `API + "/users/" + id`.
PROGRAM_HOST = re.compile(
    r"""^\s*(?:new\s+URL\s*\(\s*)?(?:`\$\{(?P<template>[^}]*)\}/|(?P<plain>[\w$.]+)\s*\+\s*['"`]/)"""
)
#: The length, or a part of the request that is not text.
NOT_THE_TEXT = re.compile(r"\.\s*(?:length|size|mimetype)\b")


@dataclass(frozen=True)
class Scope:
    """A variable that carries input, and the block where it can be used."""

    name: str
    start: int
    end: int


# Correccion - Poll: la entrada tambien se sigue a una segunda variable (#260)
def names_at(views: Views, offset: int, *, url: bool = False) -> set[str]:
    """The variables that carry input at `offset`. With `url`, an address whose server is
    written in the program is left out: only its path can change."""
    key = f"second variables {url}"
    if key not in views.known:
        views.known[key] = _second_variables(views, url)
    return input_names(views) | {
        scope.name for scope in views.known[key] if scope.start <= offset < scope.end
    }


def _second_variables(views: Views, url: bool) -> list[Scope]:
    if not input_names(views):
        return []
    code = with_templates(views, 0, len(views.code))
    blocks = _blocks(views.code)
    known = [Scope(name, 0, len(code)) for name in framework_inputs(views)]
    for match in DECLARATION.finditer(code):
        names = declared_names(match) & input_names(views)
        if names and _is_the_input(blank_brackets(match.group("value"))):
            known += [Scope(name, *_block_at(blocks, match.start(), len(code))) for name in names]
    checked = guarded_values(views) | checked_values(views)
    found: list[Scope] = []
    for _ in range(STEPS):
        new = []
        for match in SECOND.finditer(code):
            around = {s.name for s in known if s.start <= match.start() < s.end}
            if not around or match.group("name") in around:
                continue
            end = _value_end(views.code, match.end())
            value, text = code[match.end() : end], views.text[match.end() : end]
            if value.startswith(("{", "[")):
                continue  # an object has many fields, and most of them are not an address
            if PATH_CHECK.search(value) or is_check(text) or NOT_THE_TEXT.search(value):
                continue
            if url and _server_is_fixed(text, around):
                continue
            if carries_input(outside_calls(SAME_TEXT.sub("+", value)), around, checked):
                new.append(Scope(match.group("name"), *_block_at(blocks, match.start(), len(code))))
        if not new:
            break
        known += new
        found += new
    return found


def _is_the_input(value: str) -> bool:
    """`req.query.name`, but not `users.get(req.cookies.token)`, which is a value of the program."""
    value = SAME_TEXT.sub("+", value)
    return any(
        outside_calls(value[: match.start()] + "@").endswith("@")
        for match in REQUEST_INPUT.finditer(value)
    )


def _server_is_fixed(text: str, names: set[str]) -> bool:
    if any(pattern.match(text) for pattern in (FIXED_HOST, FIXED_URL, OWN_SITE)):
        return True
    if host_is_fixed(text, names):
        return True
    match = PROGRAM_HOST.match(text)
    return match is not None and not carries_input(match["template"] or match["plain"], names)


def _value_end(code: str, start: int) -> int:
    """The end of the value: a `;`, or a line end outside of brackets."""
    depth = 0
    for i in range(start, len(code)):
        char = code[i]
        if char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
            if depth < 0:
                return i
        elif depth == 0 and (char == ";" or (char == "\n" and code[start:i].strip())):
            return i
    return len(code)


def _blocks(code: str) -> list[tuple[int, int]]:
    """Each `{ ... }` of the file, the inner ones first."""
    blocks, opened = [], []
    for match in re.finditer(r"[{}]", code):
        if match.group() == "{":
            opened.append(match.start())
        elif opened:
            blocks.append((opened.pop(), match.end()))
    return blocks


def _block_at(blocks: list[tuple[int, int]], offset: int, length: int) -> tuple[int, int]:
    return next(((a, b) for a, b in blocks if a < offset < b), (0, length))
