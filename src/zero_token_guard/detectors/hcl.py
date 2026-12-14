"""A small reader of HCL, the language of Terraform files (#161).

It keeps what the rules need: the blocks (`resource "aws_s3_bucket" "logs" { ... }`), their
labels, and each attribute with the text of its value and its line. Values are not evaluated:
`strings()` gives the plain strings written in a value, and the rules decide with those. Lists,
objects, function calls, heredocs and `${...}` inside strings are read whole, so a value that
spans lines is one attribute. Text it does not understand is skipped up to the end of the line.
"""

from __future__ import annotations

import bisect
import re
from collections.abc import Iterator
from dataclasses import dataclass, field

IDENTIFIER = re.compile(r"[A-Za-z_][\w-]*")
HEREDOC = re.compile(r"<<-?([A-Za-z_]\w*)[ \t]*\r?\n")
#: A string without `${...}`, whose value is known without running Terraform.
PLAIN_STRING = re.compile(r'"((?:[^"\\$%]|\\.|\$(?!\{)|%(?!\{))*)"')
#: Deeper blocks are not read; real files nest a few levels.
MAX_DEPTH = 64


@dataclass(frozen=True)
class Attribute:
    #: The text of the value, as written (`["0.0.0.0/0"]`, `var.port`, `true`).
    value: str
    line: int

    def strings(self) -> list[str]:
        """The plain strings written in the value, without their quotes."""
        return [match.group(1) for match in PLAIN_STRING.finditer(self.value)]

    def string(self) -> str | None:
        """The value when it is one plain string, or a bare word such as `true` or `22`."""
        value = self.value.strip()
        match = PLAIN_STRING.fullmatch(value)
        if match:
            return match.group(1)
        return value if re.fullmatch(r"[\w.-]+", value) else None

    def number(self) -> int | None:
        value = self.string()
        return int(value) if value is not None and re.fullmatch(r"-?\d+", value) else None

    def is_true(self) -> bool:
        return self.string() == "true"


@dataclass
class Block:
    kind: str
    labels: tuple[str, ...]
    line: int
    attributes: dict[str, Attribute] = field(default_factory=dict)
    blocks: list[Block] = field(default_factory=list)

    def get(self, name: str) -> Attribute | None:
        return self.attributes.get(name)

    def children(self, kind: str) -> list[Block]:
        return [block for block in self.blocks if block.kind == kind]

    def walk(self) -> Iterator[Block]:
        """This block and every block inside it."""
        yield self
        for block in self.blocks:
            yield from block.walk()

    def resources(self, *types: str) -> Iterator[Block]:
        """The `resource` and `data` blocks of these types, at the top of the file."""
        for block in self.blocks:
            if block.kind in ("resource", "data") and block.labels and block.labels[0] in types:
                yield block


def parse(text: str) -> Block:
    """The blocks and attributes of an HCL file, inside a root block without a kind."""
    root = Block("", (), 1)
    _Parser(text).body(root, 0)
    return root


class _Parser:
    def __init__(self, text: str) -> None:
        self.text = text
        self.index = 0
        self.newlines = [match.start() for match in re.finditer("\n", text)]

    def line(self, position: int) -> int:
        return bisect.bisect_right(self.newlines, position - 1) + 1

    def body(self, block: Block, depth: int) -> None:
        text = self.text
        while True:
            self.skip(newlines=True)
            if self.index >= len(text):
                return
            if text[self.index] == "}":
                self.index += 1
                if depth:
                    return
                continue
            start = self.index
            name = IDENTIFIER.match(text, start)
            if name is None:
                self.skip_line()
                continue
            self.index = name.end()
            self.skip(newlines=False)
            if text.startswith("=", self.index) and not text.startswith("==", self.index):
                self.index += 1
                value_start = self.index
                self.expression()
                value = text[value_start : self.index].strip()
                block.attributes[name.group()] = Attribute(value, self.line(start))
                continue
            labels = self.labels()
            if labels is None:
                self.skip_line()
                continue
            child = Block(name.group(), tuple(labels), self.line(start))
            block.blocks.append(child)
            if depth >= MAX_DEPTH:
                self.index = len(text)
                return
            self.body(child, depth + 1)

    def labels(self) -> list[str] | None:
        """The labels of a block up to its `{`, which is read; None when it is not a block."""
        text, labels = self.text, []
        while self.index < len(text):
            self.skip(newlines=False)
            if text.startswith("{", self.index):
                self.index += 1
                return labels
            if text.startswith('"', self.index):
                start = self.index
                self.string()
                labels.append(text[start + 1 : self.index - 1])
                continue
            word = IDENTIFIER.match(text, self.index)
            if word is None:
                return None
            labels.append(word.group())
            self.index = word.end()
        return None

    def expression(self) -> None:
        """Moves to the end of a value: the end of its line, outside brackets and strings."""
        text, depth = self.text, 0
        while self.index < len(text):
            char = text[self.index]
            if char in "([{":
                depth += 1
            elif char in ")]}":
                if depth == 0:
                    return
                depth -= 1
            elif char == '"':
                self.string()
                continue
            elif char == "<" and (heredoc := HEREDOC.match(text, self.index)):
                end = re.compile(rf"^[ \t]*{heredoc.group(1)}[ \t]*\r?$", re.MULTILINE)
                closing = end.search(text, heredoc.end())
                self.index = closing.end() if closing else len(text)
                continue
            elif char == "#" or text.startswith(("//", "/*"), self.index):
                if depth == 0:
                    return  # the comment is not part of the value
                self.skip(newlines=True)
                continue
            elif char == "\n" and depth == 0:
                return
            self.index += 1

    def string(self) -> None:
        """Moves past a string that starts at the index, with any `${...}` inside it."""
        text = self.text
        self.index += 1
        while self.index < len(text):
            char = text[self.index]
            if char == "\\":
                self.index += 2
            elif char == '"':
                self.index += 1
                return
            elif char == "\n":
                return
            elif text.startswith(("${", "%{"), self.index):
                self.index += 2
                depth = 1
                while self.index < len(text) and depth:
                    inner = text[self.index]
                    if inner == '"':
                        self.string()
                        continue
                    depth += {"{": 1, "}": -1}.get(inner, 0)
                    self.index += 1
            else:
                self.index += 1

    def skip(self, newlines: bool) -> None:
        """Moves past spaces and comments; also past line breaks when asked."""
        text = self.text
        while self.index < len(text):
            char = text[self.index]
            if char in " \t\r" or (newlines and char == "\n"):
                self.index += 1
            elif char == "#" or text.startswith("//", self.index):
                self.skip_line(keep_newline=True)
            elif text.startswith("/*", self.index):
                end = text.find("*/", self.index + 2)
                self.index = len(text) if end == -1 else end + 2
            else:
                return

    def skip_line(self, keep_newline: bool = False) -> None:
        end = self.text.find("\n", self.index)
        if end == -1:
            self.index = len(self.text)
        else:
            self.index = end if keep_newline else end + 1
