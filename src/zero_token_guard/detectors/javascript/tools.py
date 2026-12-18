"""The functions that an AI model can call (#207).

    server.tool("read_note", { name: z.string() }, async ({ name }) => ...)

The model writes `name`, and it may be repeating the text of a web page, an email or an issue
written by somebody else, so it is as dangerous as a field of a web request.

- MCP servers: `server.tool`, `server.registerTool`, `server.resource`, `server.registerResource`
  and the `addTool` of fastmcp.
- The Vercel AI SDK, LangChain and others: `tool({ execute: async ({ name }) => ... })` and
  `tool(async ({ name }) => ..., { ... })`.

An argument that its schema limits (`z.enum([...])`, `z.number()`, `.regex(...)`) is left out.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass

from zero_token_guard.detectors.common.views import (
    Views,
    call_arguments,
    first_argument_end,
    skip_space,
    split_values,
)

MCP_FILE = re.compile(r"modelcontextprotocol|\bfastmcp\b|\bMcpServer\b|mcp-handler|mcp-adapter")
MCP_TOOL = re.compile(r"\.\s*(?P<method>tool|registerTool|addTool|resource|registerResource)\s*\(")
SDK_FILE = re.compile(r"""['"](?:ai|langchain|@ai-sdk/|@langchain/|@mastra/|@openai/agents)""")
SDK_TOOL = re.compile(r"(?<![\w$.])(?P<method>tool|dynamicTool|createTool)\s*\(")
#: `execute: async (...) =>`, `async execute(...) {` in the object that describes a tool.
EXECUTE = re.compile(r"(?<![\w$.])execute\s*(?::\s*|(?=\())")
#: The start of a function: `async (`, `function read(`, `(`, or `args =>`.
FUNCTION = re.compile(
    r"(?:async\b\s*)?(?:(?:function\b\s*[\w$]*\s*)?\(|(?P<single>[\w$]+)\s*=>)|execute\s*\("
)
NAME = re.compile(r"[A-Za-z_$][\w$]*")
#: The type of a field that cannot carry an attack, after `name: `.
LIMITED = re.compile(
    r"\s*z\s*\.\s*(?:(?:enum|nativeEnum|number|int|boolean|literal|bigint|date|uuid)\b"
    r"|coerce\s*\.\s*(?:number|boolean|bigint|date)\b"
    r"|.*\.\s*(?:regex|uuid|refine|superRefine)\s*\()",
    re.DOTALL,
)


@dataclass(frozen=True)
class Tool:
    """A function that a model can call: the names of its arguments and the span of its body."""

    names: frozenset[str]
    start: int
    end: int


def tools(views: Views) -> Iterator[Tool]:
    for file, call in ((MCP_FILE, MCP_TOOL), (SDK_FILE, SDK_TOOL)):
        if not file.search(views.text):
            continue
        for match in call.finditer(views.code):
            span = call_arguments(views, match.end())
            for start, end in split_values(views, *span) if span else []:
                tool = _tool(views, start, end, "esource" in match.group("method"))
                if tool is not None and tool.names:
                    yield tool


def _tool(views: Views, start: int, end: int, resource: bool) -> Tool | None:
    """The function in one argument of the call: written there, in its `execute`, or named."""
    if views.code[start] == "{":
        option = EXECUTE.search(views.code, start, end)
        if option is None:
            return None
        start = option.end() if ":" in option.group() else option.start()
        end = first_argument_end(views, start, end - 1)
    name = views.code[start:end].strip()
    if NAME.fullmatch(name):
        defined = re.search(
            rf"\bfunction\s+(?={re.escape(name)}\s*\()|\b(?:const|let)\s+{re.escape(name)}\s*=\s*",
            views.code,
        )
        if defined is None:
            return None
        start, end = defined.end(), len(views.code)
        if defined.group().startswith("function"):
            start = defined.start()
        named = True
    else:
        named = False
    function = FUNCTION.match(views.code, start, end)
    if function is None:
        return None
    if function.group("single"):
        return Tool(frozenset({function.group("single")}), function.end(), end)
    span = call_arguments(views, function.end())
    if span is None:
        return None
    body = _body(views, span[1] + 1, end, named)
    if body is None:
        return None
    parameters = split_values(views, *span)
    # `async (uri, { id }) =>` of a resource; `async (args, extra) =>` of a tool.
    kept = parameters[:2] if resource and len(parameters) > 1 else parameters[: not resource]
    names = frozenset().union(*(_names(views, *parameter) for parameter in kept))
    return Tool(names, *body)


def _body(views: Views, start: int, end: int, named: bool) -> tuple[int, int] | None:
    """After the parameters: `=> value`, `=> { ... }`, `{ ... }`, maybe with a type before."""
    after = skip_space(views.code, start)
    if not views.code.startswith(("=>", "{", ":"), after):
        return None  # `(a + b) * c`, not a function
    arrow = views.code.find("=>", after, end)
    brace = views.code.find("{", after, end)
    if arrow != -1 and (brace == -1 or arrow < brace or views.code[after] != "{"):
        after = skip_space(views.code, arrow + 2)
    elif brace != -1:
        after = brace
    else:
        return None
    if views.code[after : after + 1] in {"{", "("}:
        inside = call_arguments(views, after + 1)
        return inside
    return None if named else (after, end)


def _names(views: Views, start: int, end: int) -> set[str]:
    """`args: Args` -> {"args"}; `{ path, name: file = "" }: Args` -> {"path", "file"}."""
    if views.code[start] != "{":
        name = NAME.match(views.code, start, end)
        return {name.group()} if name else set()
    inside = call_arguments(views, start + 1)
    found = set()
    for field_start, field_end in split_values(views, *inside) if inside else []:
        names = NAME.findall(views.code[field_start:field_end].split("=")[0])
        if names and not _is_limited(views, names[0]):
            found.add(names[-1])
    return found


def _is_limited(views: Views, field: str) -> bool:
    """Every schema of the file gives this field a type that cannot carry an attack."""
    types = [
        views.code[match.end() : first_argument_end(views, match.end(), len(views.code))]
        for match in re.finditer(rf"(?<![\w$.]){re.escape(field)}\s*:(?=\s*z\s*\.)", views.code)
    ]
    return bool(types) and all(LIMITED.match(kind) for kind in types)
