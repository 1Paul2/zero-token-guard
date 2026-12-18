"""The JavaScript inside `.vue`, `.svelte`, `.astro` and `.html` files (#154).

`code_of` turns such a file into a JavaScript text with the same lines: the `<script>` blocks
(and the `---` front matter of Astro) stay as they are, and the rest becomes blank, so every
finding points to the line of the original file. Blocks that are not JavaScript
(`type="application/json"`, templates...) are left out.

The template directives that insert HTML without escaping it (`v-html="value"` in Vue,
`{@html value}` in Svelte, `set:html={value}` in Astro, `x-html` of Alpine in a page) are
written as an `innerHTML` assignment on their own line, so ZTG-JS-002 checks them like any
other: a constant or a value passed through a sanitizer is not reported.
"""

from __future__ import annotations

import html
import re

EMBEDDED_EXTENSIONS = frozenset({".vue", ".svelte", ".astro", ".html", ".htm"})

SCRIPT = re.compile(r"<script\b([^>]*)>(.*?)</script\s*>", re.IGNORECASE | re.DOTALL)
TYPE = re.compile(r"""\btype\s*=\s*["']?([^"'\s>]+)""", re.IGNORECASE)
#: `type` values of a `<script>` that browsers (or the framework) run as JavaScript.
JS_TYPES = frozenset(
    {
        "module", "text/javascript", "application/javascript", "text/ecmascript",
        "application/ecmascript", "text/babel", "text/jsx", "text/typescript", "ts",
    }
)  # fmt: skip
ASTRO_FRONT_MATTER = re.compile(r"\A(\s*---[ \t]*\n)(.*?)\n---[ \t]*(?:\n|\Z)", re.DOTALL)
COMMENT = re.compile(r"<!--.*?-->", re.DOTALL)

VUE_HTML = re.compile(
    r"""(?<![\w:-])(?:v-html|x-html|(?:v-bind)?:inner-?html)\s*=\s*(?:"([^"]*)"|'([^']*)')""",
    re.IGNORECASE,
)
SVELTE_HTML = re.compile(r"\{@html\s")
ASTRO_HTML = re.compile(r"(?<![\w:-])set:html\s*=\s*")


def code_of(text: str, suffix: str) -> str:
    """The JavaScript of the file, with every line where it was."""
    out = [char if char == "\n" else " " for char in text]
    taken = []
    if suffix == ".astro":
        front = ASTRO_FRONT_MATTER.match(text)
        if front:
            taken.append((front.start(2), front.end(2)))
    hidden = COMMENT.sub(lambda match: re.sub(r"[^\n]", " ", match.group()), text)
    for match in SCRIPT.finditer(hidden):
        kind = TYPE.search(match.group(1))
        if kind is None or kind.group(1).casefold() in JS_TYPES:
            taken.append((match.start(2), match.end(2)))
    for start, end in taken:
        out[start:end] = text[start:end]
    lines = "".join(out).split("\n")
    for offset, value in _html_values(hidden, suffix):
        if any(start <= offset < end for start, end in taken):
            continue  # inside a script: the rules already read it
        number = hidden.count("\n", 0, offset)
        if lines[number].strip():
            continue  # the line holds code already; keep it as it is
        one_line = " ".join(value.split())
        lines[number] = f"__template.innerHTML = {one_line};"
    return "\n".join(lines)


def _html_values(text: str, suffix: str):
    """Each directive that inserts HTML, as (offset, expression)."""
    if suffix in {".vue", ".html", ".htm"}:
        for match in VUE_HTML.finditer(text):
            value = match.group(1) if match.group(1) is not None else match.group(2)
            yield match.start(), html.unescape(value)
    if suffix == ".svelte":
        for match in SVELTE_HTML.finditer(text):
            value = _braced(text, match.end())
            if value is not None:
                yield match.start(), value
    if suffix == ".astro":
        for match in ASTRO_HTML.finditer(text):
            rest = text[match.end() :]
            if rest.startswith("{"):
                value = _braced(text, match.end() + 1)
            elif rest[:1] in {'"', "'"}:
                end = rest.find(rest[0], 1)
                value = rest[: end + 1] if end > 0 else None
            else:
                value = None
            if value is not None:
                yield match.start(), value


def _braced(text: str, start: int) -> str | None:
    """The expression from `start` to its closing `}`, or None when it never closes."""
    depth = 0
    quote = ""
    index = start - 1
    end = min(len(text), start + 2000)
    while index + 1 < end:
        index += 1
        char = text[index]
        if quote:
            if char == "\\":
                index += 1  # the escaped character
            elif char == quote:
                quote = ""
        elif char in "\"'`":
            quote = char
        elif char in "{([":
            depth += 1
        elif char in "})]":
            if depth == 0:
                return text[start:index] if char == "}" else None
            depth -= 1
    return None
