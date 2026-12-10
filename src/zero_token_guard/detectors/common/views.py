"""A source file without its comments and strings, for languages that Python cannot parse.

The lexer of each language finds the comments, strings, template literals and regex literals.
With them, `Views` gives two texts with the same offsets as the file:
- `code`: comments and the inside of strings blanked, to find real calls and assignments
  (`// eval(x)` and `"eval("` are never matched);
- `text`: only comments blanked, to read the argument of a call.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path


@dataclass(frozen=True)
class Token:
    kind: str  # "comment", "string", "template" or "regex"
    start: int
    end: int  # exclusive


def blank(text: str, spans: list[tuple[int, int]]) -> str:
    """Replace each span with spaces, keeping newlines so offsets and lines stay put."""
    chars = list(text)
    for start, end in spans:
        for k in range(start, min(end, len(chars))):
            if chars[k] != "\n":
                chars[k] = " "
    return "".join(chars)


@dataclass
class Views:
    text: str  # comments blanked
    code: str  # comments and string contents blanked
    tokens: list[Token]
    path: Path = Path()
    _starts: dict[int, Token] | None = None
    #: Answers that several rules need and that are the same for the whole file.
    known: dict[str, set[str]] = field(default_factory=dict)

    @classmethod
    def of(cls, source: str, tokens: list[Token], path: Path = Path()) -> Views:
        """The views of `source`, whose `tokens` were found by the lexer of its language."""
        comments = [(t.start, t.end) for t in tokens if t.kind == "comment"]
        text = blank(source, comments)
        inner = [(t.start + 1, t.end - 1) for t in tokens if t.kind != "comment"]
        return cls(text, blank(text, inner), tokens, path)

    def literal_at(self, position: int) -> Token | None:
        """The string/template token starting at `position`, if any."""
        token = self.starts.get(position)
        return token if token is not None and token.kind in {"string", "template"} else None

    @property
    def starts(self) -> dict[int, Token]:
        if self._starts is None:
            self._starts = {token.start: token for token in self.tokens}
        return self._starts


def skip_space(text: str, i: int) -> int:
    while i < len(text) and text[i].isspace():
        i += 1
    return i


def call_arguments(views: Views, i: int) -> tuple[int, int] | None:
    """The span of the arguments of the call whose `(` is at `i - 1`."""
    depth = 0
    for j in range(i, len(views.code)):
        char = views.code[j]
        if char in "([{":
            depth += 1
        elif char in ")]}":
            if depth == 0:
                return i, j
            depth -= 1
    return None


def argument_after_comma(views: Views, i: int) -> int | None:
    """Position of the second argument of the call whose `(` is at `i - 1`."""
    depth = 0
    for j in range(i, len(views.code)):
        char = views.code[j]
        if char in "([{":
            depth += 1
        elif char in ")]}":
            if depth == 0:
                return None
            depth -= 1
        elif char == "," and depth == 0:
            return j + 1
    return None


def first_argument_end(views: Views, start: int, end: int) -> int:
    """Where the first argument of a call ends (its top-level comma, or `end`)."""
    depth = 0
    for j in range(start, end):
        char = views.code[j]
        if char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
        elif char == "," and depth == 0:
            return j
    return end


def split_values(views: Views, start: int, end: int) -> list[tuple[int, int]]:
    """The span of each value separated by commas: the arguments of a call, or the items
    between the brackets of an array."""
    spans = []
    while start < end:
        stop = first_argument_end(views, start, end)
        start = skip_space(views.text, start)
        if start < stop:
            spans.append((start, stop))
        start = stop + 1
    return spans


def blank_brackets(code: str) -> str:
    """`FILES[req.params.id]`: a value used as a key picks from a fixed set, so it is blanked."""
    out, depth = [], 0
    for char in code:
        if char == "[":
            depth += 1
        elif char == "]" and depth:
            depth -= 1
            out.append(" ")
            continue
        out.append(" " if depth and char != "\n" else char)
    return "".join(out)
