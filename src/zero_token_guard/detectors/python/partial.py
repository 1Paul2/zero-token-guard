"""Read a Python file that has a syntax error (issue #194).

`ast.parse` gives nothing for a file with one broken line, so a half-written file, or one that
uses the syntax of a newer Python than the one running the hook, would not be checked at all.
Here the statement that fails is replaced by one that does nothing, and the file is parsed again,
up to a limit. The line numbers do not change, so the findings in the rest of the file are
exact. The replaced lines are not checked.

Only imported when a file does not parse, which is rare.
"""

from __future__ import annotations

import ast
import re

#: At most this many lines are replaced.
MAX_ATTEMPTS = 20
#: Characters parsed in all the attempts together, so a large file gets fewer of them.
MAX_PARSED = 2_000_000

LINE_BREAK = re.compile(r"\r\n|\r|\n")
#: "expected an indented block after 'if' statement on line 3"
BLOCK_WITHOUT_BODY = re.compile(r"expected an indented block after .* on line (\d+)")
TRY_WITHOUT_EXCEPT = re.compile(r"expected 'except'")

#: What replaces a broken line that starts a block, so the lines inside it are still read. The
#: others become `if 1:`.
BLOCKS = {
    "elif": "elif 1:",
    "else": "else:",
    "try": "try:",
    "except": "except Exception:",
    "finally": "finally:",
}


def parse_rest(text: str, error: SyntaxError) -> ast.Module | None:
    """The module without the statements that do not parse. `error` is what parsing the whole
    `text` raised. None when the rest cannot be read either."""
    lines = LINE_BREAK.split(text)
    replaced: set[int] = set()
    for _ in range(max(1, min(MAX_ATTEMPTS, MAX_PARSED // max(1, len(text))))):
        if not _replace(lines, error, replaced):
            return None
        try:
            return ast.parse("\n".join(lines))
        except SyntaxError as next_error:
            error = next_error
        except (ValueError, RecursionError, MemoryError):
            return None
    return None


def _replace(lines: list[str], error: SyntaxError, replaced: set[int]) -> bool:
    """Change the line that causes `error`. False when there is nothing left to change."""
    message = error.msg or ""
    empty_block = BLOCK_WITHOUT_BODY.search(message)
    if empty_block:
        index = int(empty_block[1]) - 1
        if not 0 <= index < len(lines):
            return False
        lines[index] = _indentation(lines[index]) + "pass"
        replaced.add(index)
        return True
    index = min((error.lineno or 1), len(lines)) - 1
    if TRY_WITHOUT_EXCEPT.search(message):
        opening = _opening_try(lines, index)
        if opening is not None:
            lines[opening] = _indentation(lines[opening]) + "if 1:"
            return True
    while index >= 0 and not lines[index].strip():
        index -= 1  # already empty: the cause is above
    if index < 0:
        return False
    if index in replaced:
        lines[index] = ""
    else:
        lines[index] = _placeholder(lines, index)
        replaced.add(index)
    return True


def _placeholder(lines: list[str], index: int) -> str:
    """A line that does nothing, with the same indentation. It opens a block when the next line
    is inside it."""
    space = _indentation(lines[index])
    following = next((line for line in lines[index + 1 :] if line.strip()), "")
    word = re.match(r"\s*(\w*)", lines[index])[1]
    if len(_indentation(following).expandtabs()) > len(space.expandtabs()):
        return space + BLOCKS.get(word, "if 1:")
    return space + "pass"


def _indentation(line: str) -> str:
    return line[: len(line) - len(line.lstrip(" \t"))]


def _opening_try(lines: list[str], index: int) -> int | None:
    """The `try:` above `index` that has no `except`: the nearest one that is not inside the
    block of the line at `index`."""
    limit = len(_indentation(lines[index]).expandtabs())
    if not lines[index].strip():
        limit = len(lines[index]) + 1_000  # the end of the file: any `try` may be the open one
    for number in range(index - 1, -1, -1):
        line = lines[number]
        if re.match(r"\s*try\s*:", line) and len(_indentation(line).expandtabs()) <= limit:
            return number
    return None
