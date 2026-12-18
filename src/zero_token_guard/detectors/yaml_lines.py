"""A small reader of YAML files, line by line, for the rules of #157 and #158.

The standard library has no YAML reader and the project has no dependencies. Workflows,
Compose and Kubernetes files only use a small part of YAML, so this module reads that part
into a tree of `Node`s, keeping the line of every key:

- `key: value` and `key:` followed by more indented lines;
- lists (`- item`, `- key: value`), also at the same indentation as their key;
- block texts (`run: |` and `>`), kept line by line with their numbers;
- one-line maps and lists (`with: { ref: main }`, `on: [push, pull_request]`);
- comments, quotes and several documents in one file (`---`).

It only reads text: it never builds objects from tags (`!!python/object`), follows anchors or
runs anything, so a hostile file can do no more than be read wrongly. Whatever it does not
understand is skipped, and the rules that use it then find nothing there.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass, field

KEY = re.compile(
    r"""^(?P<key>"[^"]*"|'[^']*'|[^\s#'"\-{\[][^:#]*?|-[^\s:#][^:#]*?)\s*:(?:\s+(?P<value>.*)|$)"""
)
BLOCK = re.compile(r"^[|>][+-]?\d?[+-]?$")
#: Most nodes a file may have: a larger one is generated, not written by hand.
MAX_NODES = 50_000


@dataclass
class Node:
    """A key (or a list item, with `key` None) and what it holds."""

    key: str | None
    value: str
    line: int
    indent: int
    children: list[Node] = field(default_factory=list)
    #: The lines of a block text (`run: |`), or of a value that goes on several lines.
    lines: list[tuple[int, str]] = field(default_factory=list)

    def get(self, key: str) -> Node | None:
        return next((child for child in self.children if child.key == key), None)

    def items(self) -> list[Node]:
        """The list items under this key."""
        return [child for child in self.children if child.key is None]

    @property
    def text(self) -> str:
        """The value as text: the block lines joined, or the scalar without quotes."""
        if self.lines:
            return "\n".join(text for _, text in self.lines)
        return unquote(self.value)

    def text_lines(self) -> list[tuple[int, str]]:
        """The value line by line, with the line of the file of each one."""
        return self.lines or [(self.line, self.value)]

    def walk(self) -> Iterator[Node]:
        for child in self.children:
            yield child
            yield from child.walk()


def unquote(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        return value[1:-1]
    return value


def without_comment(value: str) -> str:
    """The value without a ` # comment` that is outside quotes."""
    quote = ""
    for index, char in enumerate(value):
        if quote:
            if char == quote:
                quote = ""
        elif char in "\"'" and (index == 0 or value[index - 1] in " \t:[{,"):
            quote = char
        elif char == "#" and (index == 0 or value[index - 1] in " \t"):
            return value[:index].rstrip()
    return value.rstrip()


def parse(text: str) -> Node:
    """The tree of `text`; every document of the file hangs from the same root."""
    root = Node(None, "", 0, -1)
    stack: list[Node] = [root]
    block: Node | None = None  # the node whose block text is being read
    count = 0
    for number, raw in enumerate(text.splitlines(), start=1):
        stripped = raw.strip()
        indent = len(raw) - len(raw.lstrip(" "))
        if block is not None:
            if not stripped or indent > block.indent:
                block.lines.append((number, raw.strip()))
                continue
            block = None
        if not stripped or stripped.startswith("#"):
            continue
        if stripped in {"---", "..."} or stripped.startswith("--- "):
            stack = [root]
            continue
        count += 1
        if count > MAX_NODES:
            break
        top = stack[-1]
        if top.value and not top.lines and indent > top.indent and top is not root:
            # A plain value that goes on in the next lines.
            top.lines = [(top.line, top.value), (number, stripped)]
            continue
        if top.lines and indent > top.indent and top is not root and top.value:
            top.lines.append((number, stripped))
            continue
        item = stripped == "-" or stripped.startswith("- ")
        while len(stack) > 1 and (
            stack[-1].indent > indent
            or stack[-1].indent == indent
            and not (item and stack[-1].key is not None and not stack[-1].value)
        ):
            stack.pop()
        parent = stack[-1]
        if item:
            node = Node(None, "", number, indent)
            parent.children.append(node)
            stack.append(node)
            rest = stripped[1:].lstrip()
            if not rest:
                continue
            offset = indent + len(stripped) - len(rest)
            parent, indent, stripped = node, offset, rest
            if not KEY.match(rest):
                node.value = without_comment(rest)
                _flow(node)
                continue
        match = KEY.match(stripped)
        if match is None:
            continue
        value = without_comment(match.group("value") or "")
        node = Node(unquote(match.group("key")), value, number, indent)
        parent.children.append(node)
        stack.append(node)
        if BLOCK.match(value):
            node.value = ""
            block = node
        else:
            _flow(node)
    return root


def _flow(node: Node) -> None:
    """Read a one-line map or list (`{ a: 1, b: 2 }`, `[a, b]`) into children."""
    value = node.value.strip()
    if len(value) < 2 or (value[0], value[-1]) not in {("{", "}"), ("[", "]")}:
        return
    for part in _split(value[1:-1]):
        if value[0] == "{":
            key, _, rest = part.partition(":")
            node.children.append(Node(unquote(key), rest.strip(), node.line, node.indent + 1))
        else:
            node.children.append(Node(None, part, node.line, node.indent + 1))


def _split(text: str) -> list[str]:
    """Split on the commas that are outside quotes and brackets."""
    parts, depth, quote, start = [], 0, "", 0
    for index, char in enumerate(text):
        if quote:
            if char == quote:
                quote = ""
        elif char in "\"'":
            quote = char
        elif char in "{[(":
            depth += 1
        elif char in "}])":
            depth -= 1
        elif char == "," and depth == 0:
            parts.append(text[start:index].strip())
            start = index + 1
    parts.append(text[start:].strip())
    return [part for part in parts if part]
