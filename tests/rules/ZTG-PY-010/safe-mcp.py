import httpx
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("web")


@mcp.tool()
def weather(city: str) -> str:
    return httpx.get("https://api.example.com/weather", params={"city": city}).text
