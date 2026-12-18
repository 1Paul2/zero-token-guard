"""The interface every detector implements, and the file object they all share."""

from __future__ import annotations

import ast
import re
import warnings
from abc import ABC, abstractmethod
from functools import cached_property
from pathlib import Path
from typing import ClassVar

from zero_token_guard.findings import Finding

PYTHON_EXTENSIONS = frozenset({".py", ".pyw"})
#: The first line of a script without an extension, such as `bin/deploy`, says how it runs.
PYTHON_SCRIPT = re.compile(r"#![^\n]*\bpython[\d.]*\b")
NODE_SCRIPT = re.compile(r"#![^\n]*\b(?:node|nodejs|deno|bun|tsx|ts-node)\b")


def is_script_of(path: Path, text: str, first_line: re.Pattern[str]) -> bool:
    """A file without an extension whose `#!` line runs it with this program."""
    return not path.suffix and first_line.match(text) is not None


class SourceFile:
    """A file read once, shared by every detector that scans it.

    The text is decoded as UTF-8 (invalid bytes replaced). Derived views such as the list of
    lines or the Python syntax tree are computed the first time a detector asks for them and
    then reused by the others.
    """

    def __init__(self, path: Path, text: str) -> None:
        self.path = path
        self.text = text
        #: The first line that Python could not read, once a detector asked for the syntax tree.
        #: The code around it was not checked.
        self.broken_line: int | None = None

    @cached_property
    def lines(self) -> list[str]:
        return self.text.splitlines()

    # Correccion - Poll: un error de sintaxis ya no deja sin revisar el resto del archivo
    # Correccion - Poll: also reads Python scripts without an extension (#199)
    @cached_property
    def python_ast(self) -> ast.Module | None:
        """The parsed Python module, or None if this is not Python or cannot be read at all.

        With a syntax error it is the module without the statements that fail, and `broken_line`
        says where the first one is (python/partial.py)."""
        if self.path.suffix.casefold() not in PYTHON_EXTENSIONS and not is_script_of(
            self.path, self.text, PYTHON_SCRIPT
        ):
            return None
        try:
            # Warnings such as "invalid escape sequence" would be printed on stderr, which
            # Claude Code shows to Claude: keep them silent.
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                try:
                    return ast.parse(self.text, filename=str(self.path))
                except SyntaxError as error:
                    from zero_token_guard.detectors.python.partial import parse_rest

                    self.broken_line = error.lineno or 1
                    return parse_rest(self.text, error)
        except (ValueError, RecursionError, MemoryError):
            self.broken_line = self.broken_line or 1
            return None


class Detector(ABC):
    """Base class for detectors.

    A detector declares which files it handles (by default, by extension) and returns the
    findings for one file. It must not read the file itself: everything it needs is in the
    `SourceFile`, so each file is read only once per run.
    """

    #: Short unique name, used in warnings and in the config file (#22).
    name: ClassVar[str]

    #: Extensions this detector handles (lowercase, with the dot). None means every file.
    extensions: ClassVar[frozenset[str] | None] = None

    #: Lockfiles larger than the limit for code are only given to detectors that read the
    #: versions in them (#171); the others would spend the time budget on generated text.
    reads_large_lockfiles: ClassVar[bool] = False

    def handles(self, path: Path) -> bool:
        return self.extensions is None or path.suffix.casefold() in self.extensions

    @abstractmethod
    def scan(self, source: SourceFile) -> list[Finding]:
        """Return the findings for `source` (an empty list when it is clean)."""
