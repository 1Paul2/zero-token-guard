from pathlib import Path

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("files")
BASE = Path("notes").resolve()


@mcp.tool()
def read_note(name: str) -> str:
    path = (BASE / name).resolve()
    if not path.is_relative_to(BASE):
        raise ValueError("outside the notes folder")
    return path.read_text()
