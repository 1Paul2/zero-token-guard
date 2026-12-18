from pathlib import Path

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("files")


@mcp.tool()
def read_note(name: str) -> str:
    return Path("notes", name).read_text()
