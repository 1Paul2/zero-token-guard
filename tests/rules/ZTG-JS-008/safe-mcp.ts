import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { readFile } from "node:fs/promises";
import { z } from "zod";

const server = new McpServer({ name: "files", version: "1.0.0" });
server.tool("read_note", { name: z.enum(["help", "terms"]) }, async ({ name }) => ({
  content: [{ type: "text", text: await readFile(`notes/${name}.md`, "utf8") }],
}));
