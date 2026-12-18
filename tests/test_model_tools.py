"""The arguments of the functions that an AI model can call are input (#207)."""

from pathlib import Path

import pytest

from zero_token_guard.detectors import (
    JavaScriptRulesDetector,
    PythonRulesDetector,
    SourceFile,
)

MCP = "from mcp.server.fastmcp import FastMCP, Context\nmcp = FastMCP('x')\n"
TS_MCP = 'import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";\n'
TS_MCP += 'import fs from "fs";\n'
TS_AI = 'import { tool } from "ai";\nimport fs from "fs";\n'


def python(code):
    return PythonRulesDetector().scan(SourceFile(Path("server.py"), code))


def typescript(code, name="server.ts"):
    return JavaScriptRulesDetector().scan(SourceFile(Path(name), code))


def ids(findings):
    return [finding.rule_id for finding in findings]


# --- Python ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "start",
    [
        MCP + "@mcp.tool()\ndef read(name: str):\n",
        MCP + "@mcp.tool\ndef read(name: str):\n",
        MCP + "@mcp.tool(description='Reads')\nasync def read(ctx: Context, name: str):\n",
        MCP + "@mcp.resource('notes://{name}')\ndef read(name):\n",
        "from app import mcp\n@mcp.tool()\ndef read(name: str):\n",
        "from langchain_core.tools import tool\n@tool\ndef read(name: str):\n",
        "from langchain.tools import tool\n@tool('read', return_direct=True)\ndef read(name):\n",
        "from crewai.tools import tool\n@tool('Read')\ndef read(name: str):\n",
        "from agents import function_tool\n@function_tool\ndef read(name: str):\n",
        "from pydantic_ai import Agent\n@agent.tool_plain\ndef read(name: str):\n",
    ],
)
def test_python_arguments_of_a_tool_are_input(start):
    (finding,) = python(start + "    return open('notes/' + name).read()\n")
    assert finding.rule_id == "ZTG-PY-009"
    assert "written by an AI model" in finding.message


def test_python_low_level_server_gives_the_arguments_in_a_dict():
    code = (
        "import httpx\nfrom mcp.server import Server\nserver = Server('x')\n"
        "@server.call_tool()\nasync def call_tool(name: str, arguments: dict):\n"
        "    if name == 'fetch':\n        address = arguments['url']\n"
        "        return httpx.get({0})\n"
    )
    assert ids(python(code.replace("{0}", "address"))) == ["ZTG-PY-010"]
    assert ids(python(code.replace("{0}", "arguments.get('url')"))) == ["ZTG-PY-010"]


LOAD = "def load(path):\n    return open(path).read()\n"
READ = "@mcp.tool()\ndef read(name: str):\n    return load(name)\n"


@pytest.mark.parametrize(("code", "line"), [(LOAD + READ, 4), (READ + LOAD, 7)])
def test_python_the_input_is_followed_into_other_functions(code, line):
    (finding,) = python(MCP + code)
    assert finding.line == line
    assert "read() passes to load()" in finding.message


@pytest.mark.parametrize(
    "code",
    [
        # values that the library or the program gives, or that cannot hold a path
        "@mcp.tool()\ndef read(ctx: Context):\n    return open(ctx.path).read()\n",
        "@mcp.tool()\ndef read(box: Context[A, B]):\n    return open(box.path).read()\n",
        "@mcp.tool()\ndef read(page: int):\n    return open(f'notes/{page}').read()\n",
        "@mcp.tool()\ndef read(page: Literal['a', 'b']):\n    return open(page).read()\n",
        # checks
        "@mcp.tool()\ndef read(name: str):\n    path = (BASE / name).resolve()\n"
        "    if not path.is_relative_to(BASE):\n        raise ValueError\n"
        "    return path.read_text()\n",
        "@mcp.tool()\ndef read(name: str):\n    return open(NOTES[name]).read()\n",
        # not a tool
        "@cache\ndef read(name: str):\n    return open(name).read()\n",
        "@mcp.prompt()\ndef read(name: str):\n    return open(name).read()\n",
    ],
)
def test_python_safe_tools(code):
    assert ids(python(MCP + code)) == []


def test_python_a_decorator_with_the_same_name_is_not_a_tool():
    code = "from workshop import tool\n@tool\ndef read(name: str):\n    return open(name).read()\n"
    assert ids(python(code)) == []


# --- JavaScript and TypeScript --------------------------------------------------------------


@pytest.mark.parametrize(
    "code",
    [
        TS_MCP + "server.tool('r', { p: z.string() }, async ({ p }) => {\n  fs.readFile(p);\n});",
        TS_MCP + "server.tool('r', 'Reads', { p: z.string() }, async (args, extra) => {\n"
        "  fs.readFile(args.p);\n});",
        TS_MCP + "server.registerTool('r', { inputSchema: { p: z.string() } },\n"
        "  async ({ p }: { p: string }): Promise<CallToolResult> => {\n  fs.readFile(p);\n});",
        TS_MCP + "server.registerTool('r', {}, async function ({ path: p }) {\n"
        "  fs.readFile(`notes/${p}`);\n});",
        TS_MCP + "server.resource('r', template, async (uri, { p }) => ({ t: fs.readFile(p) }));",
        TS_MCP
        + "const read = async ({ p }) => {\n  fs.readFile(p);\n};\nserver.tool('r', {}, read);",
        TS_MCP + "async function read(args: Args) {\n  fs.readFile(args.p);\n}\n"
        "server.tool('r', {}, read);",
        'import { FastMCP } from "fastmcp";\nserver.addTool({ execute: async (args) => {\n'
        "  return fs.readFile(args.p);\n} });",
        TS_AI + "const r = tool({ inputSchema: s, execute: async ({ p }) => fs.readFile(p) });",
        TS_AI + "const r = tool({ async execute({ p }) {\n  return fs.readFile(p);\n} });",
        'import { tool } from "@langchain/core/tools";\n'
        "const r = tool(async ({ p }) => fs.readFile(p), { name: 'r' });",
    ],
)
def test_js_arguments_of_a_tool_are_input(code):
    (finding,) = typescript(code)
    assert finding.rule_id == "ZTG-JS-008"
    assert "written by an AI model" in finding.message
    assert "fs.readFile(" in code.splitlines()[finding.line - 1]


def test_js_the_input_is_followed_into_other_functions():
    code = (
        TS_MCP + "async function load(address) {\n  return fetch(address);\n}\n"
        "server.tool('get', { url: z.string() }, async ({ url }) => {\n  return load(url);\n});"
    )
    (finding,) = typescript(code)
    assert (finding.rule_id, finding.line) == ("ZTG-JS-009", 4)
    assert "passed to load() on line 7" in finding.message


@pytest.mark.parametrize(
    "code",
    [
        "server.tool('r', { p: z.enum(['a', 'b']) }, async ({ p }) => fs.readFile(`n/${p}`));",
        "server.tool('r', { p: z.number().int() }, async ({ p }) => fs.readFile(`n/${p}`));",
        "server.tool('r', { p: z.string().regex(/^\\w+$/) }, async ({ p }) => fs.readFile(p));",
        "server.tool('r', { p: z.string() }, async ({ p }) => fs.readFile(NOTES[p]));",
        "server.tool('r', { p: z.string() }, async ({ p }) => fs.readFile(path.basename(p)));",
        "server.tool('r', { p: z.string() }, async ({ p }) => fetch(`https://a.example/${p}`));",
        # the same name in another function is not the argument of the tool
        "server.tool('r', { p: z.string() }, async ({ p }) => show(p));\n"
        "function start(p) {\n  fs.readFile(p);\n}",
        # the schema checks that it is a text, not an object such as `{ $ne: null }`
        "server.tool('r', { p: s }, async ({ p }) => orders.findOne({ p }));",
        "server.tool('r', async () => fs.readFile(HELP));",
        "server.tool('r', {}, missing);",
    ],
)
def test_js_safe_tools(code):
    assert ids(typescript(TS_MCP + code)) == []


def test_js_the_same_names_in_other_files_are_not_tools():
    code = 'import fs from "fs";\nworkshop.tool("r", async ({ p }) => fs.readFile(p));'
    assert ids(typescript(code)) == []
