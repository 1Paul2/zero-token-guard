"""The code of Jupyter notebooks (#156).

A notebook is JSON: its code cells hold Python, and lines that start with `!` (a shell command)
or `%` (a magic of IPython) are not Python. `python_of` joins the code cells into one Python
text, with those lines turned into `pass`, and says for each of its lines which cell and line
it came from and on which line of the `.ipynb` file that is. The cells are read together, as
the kernel runs them: a value defined in one cell and used in another is followed.

`install_commands` gives the `!pip install` and `%pip install` lines, so that the package
checks read them like a command in the terminal.
"""

from __future__ import annotations

import json
import re
from bisect import bisect_right
from dataclasses import dataclass
from itertools import accumulate

NOTEBOOK_SUFFIX = ".ipynb"

SOURCE_KEY = re.compile(r'"source"\s*:\s*')
#: Cell magics whose body is still Python.
PYTHON_CELL_MAGICS = frozenset({"time", "timeit", "capture", "prun", "debug"})
#: `files = !ls`: the output of a shell command kept in a variable.
SHELL_ASSIGNMENT = re.compile(r"^\s*[\w.\[\]]+\s*=\s*[!%]")


@dataclass(frozen=True)
class Origin:
    """Where a line of the joined code comes from."""

    cell: int  # counted from 1, among all the cells of the notebook
    line: int  # inside the cell, counted from 1
    file_line: int  # line of the .ipynb file


@dataclass(frozen=True)
class Cell:
    number: int
    kind: str
    lines: list[str]
    file_lines: list[int]


def is_notebook(path) -> bool:
    return path.suffix.casefold() == NOTEBOOK_SUFFIX


def cells(text: str) -> list[Cell]:
    """The cells of the notebook, or none when it cannot be read."""
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        return []
    raw_cells = data.get("cells") if isinstance(data, dict) else None
    if not isinstance(raw_cells, list):
        return []
    keys = [match.end() for match in SOURCE_KEY.finditer(text)]
    found = []
    for index, raw in enumerate(raw_cells):
        if not isinstance(raw, dict):
            continue
        source = raw.get("source", "")
        if isinstance(source, list):
            parts = [part for part in source if isinstance(part, str)]
        elif isinstance(source, str):
            parts = source.splitlines(keepends=True)
        else:
            continue
        lines = "".join(parts).splitlines()
        at = keys[index] if index < len(keys) and len(keys) == len(raw_cells) else None
        found.append(
            Cell(index + 1, str(raw.get("cell_type", "")), lines, _lines_in(text, at, parts))
        )
    return found


def _lines_in(text: str, at: int | None, parts: list[str]) -> list[int]:
    """The line of the file of each line of a cell, from where its `source` starts.

    Jupyter writes each line of the source as one JSON string on its own line of the file.
    When the file is laid out another way, every line of the cell gets the line of `source`."""
    joined = "".join(parts)
    count = len(joined.splitlines()) or 1
    if at is None:
        return [1] * count
    key_line = text.count("\n", 0, at) + 1
    if not (text[at : at + 1] == "[" and _one_string_per_line(text, at, parts)):
        return [key_line] * count
    ends = list(accumulate(len(part) for part in parts))
    numbers, offset = [], 0
    for line in joined.splitlines(keepends=True)[:count]:
        part = min(bisect_right(ends, offset), len(parts) - 1)
        numbers.append(key_line + 1 + part)
        offset += len(line)
    return numbers or [key_line]


def _one_string_per_line(text: str, at: int, parts: list[str]) -> bool:
    following = text[at + 1 :].split("\n", len(parts) + 1)[1 : len(parts) + 1]
    if len(following) < len(parts):
        return False
    for line, part in zip(following, parts, strict=True):
        try:
            if json.loads(line.strip().rstrip(",")) != part:
                return False
        except ValueError:
            return False
    return True


def python_of(text: str) -> tuple[str, list[Origin]]:
    """The code cells as one Python text, and the origin of each of its lines."""
    code: list[str] = []
    origins: list[Origin] = []
    for cell in cells(text):
        if cell.kind != "code" or not cell.lines:
            continue
        lines = list(cell.lines)
        first = lines[0].strip()
        if first.startswith("%%"):
            if first[2:].split(" ", 1)[0] not in PYTHON_CELL_MAGICS:
                continue  # %%bash, %%html, %%sql...: not Python
            lines[0] = ""
        continued = False
        for number, line in enumerate(lines, start=1):
            stripped = line.lstrip()
            if continued or stripped.startswith(("!", "%")) or SHELL_ASSIGNMENT.match(line):
                indent = line[: len(line) - len(stripped)]
                continued = line.rstrip().endswith("\\")
                line = f"{indent}pass" if stripped else ""
            code.append(line)
            origins.append(Origin(cell.number, number, cell.file_lines[number - 1]))
    return "\n".join(code) + "\n", origins


def install_commands(text: str) -> list[tuple[str, int]]:
    """Each shell command of the code cells (`!pip install x`, `%pip install x`), with the line
    of the file where it starts."""
    found = []
    for cell in cells(text):
        if cell.kind != "code":
            continue
        pending: list[str] = []
        start = 0
        for number, line in enumerate(cell.lines):
            stripped = line.strip()
            if not pending and not stripped.startswith(("!", "%pip", "%uv", "%conda")):
                continue
            if not pending:
                start = cell.file_lines[number]
                stripped = stripped[1:]
            if stripped.endswith("\\"):
                pending.append(stripped[:-1])
                continue
            pending.append(stripped)
            found.append((" ".join(pending), start))
            pending = []
    return found
