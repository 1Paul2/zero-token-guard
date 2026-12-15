import httpx
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("web")


@mcp.tool()
def fetch(url: str) -> str:
    return httpx.get(url).text
