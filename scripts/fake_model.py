"""A scripted stand-in for the model, used by `e2e_check.py --fake-model` (issue #191).

The real Claude Code program connects to this small server on 127.0.0.1 instead of Anthropic's
API, so the end-to-end check needs no key and no account, and uses no tokens. The server knows
the prompts of the check and answers each one with the tool call a model would make.

It fixes the vulnerable file, or quotes a hook message, only when that message is in the
conversation that Claude Code sent. If the message gets lost on the way, the check fails, as it
would with a real model. What it cannot show is whether a real model decides to fix the code.
"""

from __future__ import annotations

import json
import re
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

VULNERABLE = (
    "def find(cur, name):\n"
    "    cur.execute(f\"SELECT * FROM users WHERE name = '{name}'\")\n"
)  # fmt: skip
FIXED = (
    "def find(cur, name):\n"
    '    cur.execute("SELECT * FROM users WHERE name = ?", (name,))\n'
)  # fmt: skip
CLEAN = "def add(a, b):\n    return a + b\n"
SHELL = "import os; os.system(input())\n"

# One reported problem: "db.py:2  ZTG-PY-001 SQL injection (CWE-89)  use a parameterized..."
REPORTED = re.compile(r"[^\n]*ZTG-[A-Z]+-\d+[^\n]*")
COMMAND = re.compile(r"Run exactly this shell command once[^:\n]*: ([^\n]+)")


def write(name: str, content: str) -> dict:
    return {"name": "Write", "input": {"file_path": name, "content": content}}


def texts(content: object) -> list[str]:
    """Every text of a message: its own, and the results of the tools."""
    if isinstance(content, str):
        return [content]
    if not isinstance(content, list):
        return []
    found = []
    for block in content:
        if isinstance(block, dict):
            found += [block["text"]] if "text" in block else texts(block.get("content"))
    return found


def answer(messages: list[dict]) -> dict:
    """The next content block: a tool call, or the final text."""
    first = next((i for i, m in enumerate(messages) if m["role"] == "assistant"), len(messages))
    prompt = "\n".join(t for m in messages[:first] for t in texts(m["content"]))
    received = "\n".join(t for m in messages[first:] for t in texts(m["content"]))
    calls = sum(
        block.get("type") == "tool_use"
        for m in messages[first:]
        if m["role"] == "assistant" and isinstance(m["content"], list)
        for block in m["content"]
    )

    call = None
    if calls == 0:
        command = COMMAND.search(prompt)
        if command:
            call = {"name": "Bash", "input": {"command": command[1].strip()}}
        elif "Create db.py" in prompt:
            call = write("db.py", VULNERABLE)
        elif "Create util.py" in prompt:
            call = write("util.py", CLEAN)
        elif "Create shell.py" in prompt:
            call = write("shell.py", SHELL)
    elif calls == 1 and "Create db.py" in prompt and "ZTG-PY-001" in received:
        call = write("db.py", FIXED)
    if call:
        return {"type": "tool_use", "id": f"toolu_fake{calls}", **call}
    quoted = [line.strip() for line in REPORTED.findall(received)]
    return {"type": "text", "text": "\n".join(dict.fromkeys(quoted)) or "NONE"}


def message(block: dict) -> dict:
    stop = "tool_use" if block["type"] == "tool_use" else "end_turn"
    return {
        "id": "msg_fake",
        "type": "message",
        "role": "assistant",
        "model": "fake-model",
        "content": [block],
        "stop_reason": stop,
        "stop_sequence": None,
        "usage": {"input_tokens": 1, "output_tokens": 1},
    }


def stream(block: dict) -> str:
    """The same message as the server-sent events that Claude Code asks for."""
    whole = message(block)
    if block["type"] == "text":
        empty = {"type": "text", "text": ""}
        delta = {"type": "text_delta", "text": block["text"]}
    else:
        empty = {**block, "input": {}}
        delta = {"type": "input_json_delta", "partial_json": json.dumps(block["input"])}
    events = [
        {"type": "message_start", "message": {**whole, "content": [], "stop_reason": None}},
        {"type": "content_block_start", "index": 0, "content_block": empty},
        {"type": "content_block_delta", "index": 0, "delta": delta},
        {"type": "content_block_stop", "index": 0},
        {
            "type": "message_delta",
            "delta": {"stop_reason": whole["stop_reason"], "stop_sequence": None},
            "usage": {"output_tokens": 1},
        },
        {"type": "message_stop"},
    ]
    return "".join(f"event: {e['type']}\ndata: {json.dumps(e)}\n\n" for e in events)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args: object) -> None:
        pass

    def reply(self, body: str, kind: str = "application/json") -> None:
        data = body.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def do_GET(self) -> None:
        self.reply("{}")

    do_HEAD = do_GET

    def do_POST(self) -> None:
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
        if self.path.split("?")[0] != "/v1/messages":
            self.reply('{"input_tokens": 1}')
            return
        block = answer(body["messages"])
        if body.get("stream"):
            self.reply(stream(block), "text/event-stream")
        else:
            self.reply(json.dumps(message(block)))


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request: object, client_address: object) -> None:
        # Claude Code closes its connections when it ends. Anything else is a real error.
        if not isinstance(sys.exc_info()[1], ConnectionError):
            super().handle_error(request, client_address)


class FakeModel:
    """`with FakeModel() as model:` runs the server; model.env(...) points Claude Code to it."""

    def __enter__(self) -> FakeModel:
        self.server = Server(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *error: object) -> None:
        self.server.shutdown()
        self.server.server_close()

    def env(self, env: dict[str, str], config: Path) -> dict[str, str]:
        """env without the user's Claude settings, key and account, and with this server."""
        kept = {
            name: value
            for name, value in env.items()
            if not name.upper().startswith(("ANTHROPIC_", "CLAUDE"))
            or name.upper() == "CLAUDE_CODE_GIT_BASH_PATH"
        }
        return kept | {
            "ANTHROPIC_BASE_URL": f"http://127.0.0.1:{self.server.server_port}",
            "ANTHROPIC_API_KEY": "not-a-real-key",
            "CLAUDE_CONFIG_DIR": str(config),
            "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
            "NO_PROXY": "127.0.0.1",
        }
