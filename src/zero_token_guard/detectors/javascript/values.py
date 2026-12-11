"""Reads one value of the code: the argument of a call, or what is assigned."""

from __future__ import annotations

import re

from zero_token_guard.detectors.common.views import Views, skip_space

#: A member chain such as `req.body.password`, not followed by a call.
CHAIN = re.compile(r"(?<![\w$.])[A-Za-z_$][\w$]*(?:\s*\??\.\s*[A-Za-z_$][\w$]*)*(?![\w$])")


def _plain_literal(views: Views, i: int) -> int | None:
    """If a constant literal (string, or template without `${`) starts at `i`, the position
    after it; otherwise None."""
    i = skip_space(views.text, i)
    token = views.literal_at(i)
    if token is None:
        return None
    if token.kind == "template" and "${" in views.text[token.start : token.end]:
        return None
    return token.end


def is_constant_value(views: Views, i: int, stops: str) -> bool:
    """True if the value starting at `i` is one plain literal followed by one of `stops`."""
    end = _plain_literal(views, i)
    if end is None:
        return False
    end = skip_space(views.text, end)
    return end >= len(views.text) or views.text[end] in stops


def built_string(views: Views, i: int) -> bool:
    """True if the value at `i` is a template with `${` or a literal joined with `+`."""
    i = skip_space(views.text, i)
    token = views.literal_at(i)
    if token is None:
        return False
    if token.kind == "template" and "${" in views.text[token.start : token.end]:
        return True
    after = skip_space(views.text, token.end)
    return views.text[after : after + 1] == "+"


def with_templates(views: Views, start: int, end: int) -> str:
    """The code between `start` and `end`, with the `${...}` parts of templates put back."""
    chars = list(views.code[start:end])
    for token in views.tokens:
        if token.kind == "template" and start <= token.start and token.end <= end:
            body = views.text[token.start : token.end]
            k = 0
            while (k := body.find("${", k)) != -1:
                close = body.find("}", k)
                close = len(body) - 1 if close == -1 else close
                for m in range(k + 2, close):
                    chars[token.start - start + m] = body[m]
                k = close
    return "".join(chars)


def top_level_code(views: Views, start: int, end: int) -> str:
    """The arguments as code, with the inside of nested calls blanked: `mask(token)` and
    `token.slice(0, 4)` hide the value. `${...}` parts of templates are kept."""
    return outside_calls(with_templates(views, start, end))


def outside_calls(code: str) -> str:
    """The code with the inside of each call blanked: `mask(token) + id` -> `mask       + id`."""
    out, depth, previous = [], 0, " "
    for char in code:
        if char == "(" and depth == 0 and (previous.isalnum() or previous in "_$"):
            depth = 1
            out.append(" ")
        elif depth:
            depth += {"(": 1, ")": -1}.get(char, 0)
            out.append("\n" if char == "\n" else " ")
        else:
            out.append(char)
        if not char.isspace():
            previous = char
    return "".join(out)


def enclosing_object(code: str, i: int) -> tuple[int, int] | None:
    """The `{ ... }` around position `i` of the code, braces included."""
    depth, start = 0, None
    for j in range(i - 1, -1, -1):
        if code[j] == "}":
            depth += 1
        elif code[j] == "{":
            if depth == 0:
                start = j
                break
            depth -= 1
    if start is None:
        return None
    depth = 0
    for j in range(start, len(code)):
        if code[j] == "{":
            depth += 1
        elif code[j] == "}":
            depth -= 1
            if depth == 0:
                return start, j + 1
    return None
