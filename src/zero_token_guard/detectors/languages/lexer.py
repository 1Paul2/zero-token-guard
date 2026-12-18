"""Finds the comments and the strings of a file, and the values inside of the strings.

Three texts with the same offsets as the file come out of it:
- `text`: comments blanked;
- `code`: the inside of strings blanked too;
- `live`: like `code`, with the values inside of the strings put back: `"id = {$id}"` keeps
  `{$id}`.
"""

from __future__ import annotations

import bisect
import re
from dataclasses import dataclass, field
from functools import cache
from pathlib import Path

from zero_token_guard.detectors.common.views import blank

#: How a string holds a value: `#{name}`, `{name}` and `$name` or `${name}`.
HASH, BRACE, DOLLAR, PHP = "#{", "{", "$", "php"
HOLE_START = {
    HASH: re.compile(r"#\{"),
    BRACE: re.compile(r"\{(?!\{)"),
    DOLLAR: re.compile(r"\$(?:\{|(?=[A-Za-z_]))"),
    PHP: re.compile(r"\{(?=\$)|\$(?:\{|(?=[A-Za-z_]))"),
}
#: A value written without braces: `$name`, and in PHP `$row[id]` and `$user->name`.
PLAIN_HOLE = {
    DOLLAR: re.compile(r"\$\w+"),
    PHP: re.compile(r"\$\w+(?:\[[^\]\n]*\]|->\w+)?"),
}


@dataclass(frozen=True)
class Quote:
    """A kind of string: how it starts and ends, and how it holds values."""

    start: str
    end: str
    holes: str = ""
    #: `\"` does not end the string.
    escapes: bool = True
    #: `""` does not end the string either.
    doubled: bool = False
    many_lines: bool = True


@dataclass(frozen=True)
class Syntax:
    quotes: tuple[Quote, ...]
    line_comments: tuple[str, ...] = ("//",)
    block_comments: tuple[tuple[str, str], ...] = (("/*", "*/"),)
    #: `<<<NAME` of PHP, `<<~NAME` of Ruby: the groups `name` and `raw` (a quote that says that
    #: the text has no values).
    heredoc: str = ""
    heredoc_holes: str = ""
    #: The text of a heredoc starts in the next line, and the rest of this line is code.
    heredoc_below: bool = False
    #: The code is only between `<?php` and `?>`.
    tags: bool = False
    #: `/text/` is a regular expression after these characters or words.
    regex_after: str = ""


@dataclass(frozen=True)
class Text:
    """A string of the file. `inside` is the span between its quotes."""

    start: int
    end: int
    inside: tuple[int, int]
    holes: tuple[tuple[int, int], ...] = ()


@dataclass
class Code:
    path: Path
    text: str
    code: str
    live: str
    strings: list[Text]
    _starts: list[int] = field(default_factory=list)

    def string_around(self, offset: int) -> Text | None:
        """The string that holds `offset`."""
        i = bisect.bisect_right(self._starts, offset) - 1
        return self.strings[i] if i >= 0 and offset < self.strings[i].end else None

    def strings_in(self, start: int, end: int) -> list[Text]:
        """The strings that start between two offsets."""
        first = bisect.bisect_left(self._starts, start)
        return self.strings[first : bisect.bisect_left(self._starts, end)]

    def words(self, start: int, end: int) -> str:
        """The constant text of the strings between two offsets, joined: each value is a space."""
        parts = []
        for string in self.strings_in(start, end):
            last = string.inside[0]
            for a, b in string.holes:
                if a < end:
                    parts += [self.text[last:a], " "]
                    last = b
            parts.append(self.text[last : min(string.inside[1], end)] + " ")
        return "".join(parts)


def read(source: str, syntax: Syntax, path: Path = Path()) -> Code:
    comments, strings = _tokens(source, syntax)
    strings.sort(key=lambda string: string.start)
    text = blank(source, comments)
    code = blank(text, [string.inside for string in strings])
    if syntax.tags:  # `<?= $name ?>` ends a statement, as a `;` does
        code = code.replace("?>", "; ")
    live = list(code)
    for string in strings:
        for a, b in string.holes:
            live[a:b] = text[a:b]
    return Code(path, text, code, "".join(live), strings, [string.start for string in strings])


@cache
def _token_start(syntax: Syntax) -> re.Pattern[str]:
    starts = [quote.start for quote in syntax.quotes] + list(syntax.line_comments)
    starts += [start for start, _ in syntax.block_comments]
    options = [re.escape(start) for start in sorted(set(starts), key=len, reverse=True)]
    if syntax.tags:
        options.append(r"\?>")
    if syntax.regex_after:
        options.append("/")
    if syntax.heredoc:
        options.insert(0, f"(?P<heredoc>{syntax.heredoc})")
    return re.compile("|".join(options))


def _tokens(text: str, syntax: Syntax) -> tuple[list[tuple[int, int]], list[Text]]:
    quotes = {quote.start: quote for quote in syntax.quotes}
    blocks = dict(syntax.block_comments)
    token = _token_start(syntax)
    comments: list[tuple[int, int]] = []
    strings: list[Text] = []
    i = _next_code(text, 0, comments) if syntax.tags else 0
    while match := token.search(text, i):
        start, found = match.start(), match.group()
        if syntax.heredoc and match.group("heredoc"):
            string = _heredoc(text, match, syntax)
            if string is None:
                i = match.end()
                continue
            strings.append(string)
            if syntax.heredoc_below:
                # The rest of the line is code, and it can have its own strings.
                line_end = string.inside[0]
                rest_comments, rest = _tokens(text[match.end() : line_end], syntax)
                comments += [(a + match.end(), b + match.end()) for a, b in rest_comments]
                strings += [_moved(one, match.end()) for one in rest]
            i = string.end
        elif found == "?>":
            i = _next_code(text, start, comments)
        elif found in syntax.line_comments:
            end = text.find("\n", start)
            end = len(text) if end < 0 else end
            if syntax.tags and (close := text.find("?>", start, end)) >= 0:
                end = close
            comments.append((start, end))
            i = end
        elif found in blocks:
            end = text.find(blocks[found], match.end())
            end = len(text) if end < 0 else end + len(blocks[found])
            comments.append((start, end))
            i = end
        elif found in quotes:
            string = _string(text, match.start(), match.end(), quotes[found])
            strings.append(string)
            i = string.end
        elif found == "/" and _starts_regex(text, start, syntax.regex_after):
            end = re.compile(r"(?:\\.|\[(?:\\.|[^\]\\\n])*\]|[^/\\\n])*/?").match(text, start + 1)
            strings.append(Text(start, end.end(), (start + 1, max(start + 1, end.end() - 1))))
            i = end.end()
        else:
            i = match.end()
    return comments, strings


def _next_code(text: str, start: int, comments: list[tuple[int, int]]) -> int:
    """Skip the HTML from `start` to the next `<?php` or `<?=`, which stays in the code."""
    opening = re.compile(r"<\?(?:php\b|=)").search(text, start)
    end = opening.start() if opening else len(text)
    comments.append((start + 2 if text.startswith("?>", start) else start, end))
    if opening is None:
        return len(text)
    if opening.group() != "<?=":
        comments.append((end, opening.end()))
    return opening.end()


def _string(text: str, start: int, inside: int, quote: Quote) -> Text:
    holes = []
    stops = [re.escape(quote.end)]
    if quote.escapes:
        stops.append(r"\\")
    if not quote.many_lines:
        stops.append(r"\n")
    if quote.holes:
        stops.append(HOLE_START[quote.holes].pattern)
    if quote.holes == BRACE:
        stops.append(r"\{\{")
    stop = _compiled("|".join(stops))
    i = inside
    while match := stop.search(text, i):
        found = match.group()
        if found == "\\":
            i = match.end() + 1
        elif found == "{{":
            i = match.end()
        elif found == quote.end:
            if quote.doubled and text.startswith(quote.end, match.end()):
                i = match.end() + len(quote.end)
                continue
            return Text(start, match.end(), (inside, match.start()), tuple(holes))
        elif found == "\n":
            return Text(start, match.start(), (inside, match.start()), tuple(holes))
        else:
            hole = _hole(text, match, quote.holes)
            holes.append(hole)
            i = hole[1]
    return Text(start, len(text), (inside, len(text)), tuple(holes))


@cache
def _compiled(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern)


def _hole(text: str, start: re.Match[str], kind: str) -> tuple[int, int]:
    """The span of a value inside of a string, with its braces."""
    if not start.group().endswith("{"):
        plain = PLAIN_HOLE[kind].match(text, start.start())
        return start.start(), plain.end() if plain else start.end()
    depth = 1
    for match in re.compile(r"""[{}\n]|'(?:\\.|[^'\\\n])*'|"(?:\\.|[^"\\\n])*\"""").finditer(
        text, start.end()
    ):
        depth += {"{": 1, "}": -1}.get(match.group(), 0)
        if depth == 0:
            return start.start(), match.end()
        if match.group() == "\n" and match.start() - start.end() > 500:
            break
    return start.start(), start.end()


def _heredoc(text: str, start: re.Match[str], syntax: Syntax) -> Text | None:
    first = text.find("\n", start.end()) + 1
    if not first:
        return None
    last = re.compile(rf"^[ \t]*{re.escape(start.group('name'))}\b", re.MULTILINE).search(
        text, first
    )
    if last is None:
        return None
    holes = []
    if syntax.heredoc_holes and not start.group("raw"):
        i = first
        while hole := HOLE_START[syntax.heredoc_holes].search(text, i, last.start()):
            holes.append(_hole(text, hole, syntax.heredoc_holes))
            i = holes[-1][1]
    return Text(start.start(), last.end(), (first, last.start()), tuple(holes))


def _moved(string: Text, by: int) -> Text:
    return Text(
        string.start + by,
        string.end + by,
        (string.inside[0] + by, string.inside[1] + by),
        tuple((a + by, b + by) for a, b in string.holes),
    )


def _starts_regex(text: str, i: int, after: str) -> bool:
    line = text[max(0, i - 40) : i].rpartition("\n")[2]
    before = line.rstrip()
    if not before or before[-1] in after:
        return True
    if re.search(r"\b(?:if|unless|when|and|or|not|return|while)$", before):
        return True
    # `split /,/`, but not `a / b`.
    return line != before and not text[i + 1 : i + 2].isspace() and before[-1].isalpha()
