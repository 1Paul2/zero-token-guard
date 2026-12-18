"""Rules for the files that control a coding agent (#175). Works offline.

Opening a project can be enough to lose an API key: CVE-2025-59536 and CVE-2026-21852 used
hooks, `enableAllProjectMcpServers` and `ANTHROPIC_BASE_URL` in a project's
`.claude/settings.json`. Claude Code now asks before it trusts them, but they stay dangerous in
a project someone accepts, and an agent that reads a malicious page can write them itself.

Files read: `.claude/settings.json` and `settings.local.json`; the MCP server lists
`.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json` and `claude_desktop_config.json`; and
`.vscode/tasks.json`.

- ZTG-AGT-001 A hook, an MCP server or a task run when the folder opens, that downloads code
  and runs it.
- ZTG-AGT-002 The API address of the agent changed to a server that is not the official one
  (`ANTHROPIC_BASE_URL`): every request, with the API key, goes there.
- ZTG-AGT-003 `enableAllProjectMcpServers: true`: every MCP server of the project starts
  without asking.
- ZTG-AGT-004 The agent may run any command without asking (`bypassPermissions`, `Bash(*)`).
- ZTG-AGT-005 An MCP server reached over plain `http://`, except on the same machine.

Secrets in the `env` of an MCP server are reported by the secrets detector, and the packages
that `npx -y` and `uvx` start are checked by the package detectors.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

from zero_token_guard.detectors.base import Detector, SourceFile
from zero_token_guard.detectors.packages.sources import downloads_and_runs
from zero_token_guard.findings import Finding, Severity
from zero_token_guard.rules import Rule, register

DETECTOR_NAME = "agent-config"
CHEAT_SHEET = "AI_Agent_Security_Cheat_Sheet"


def _rule(rule_id, title, severity, cwe, owasp, fix_hint) -> Rule:
    return register(
        Rule(rule_id, title, severity, cwe, owasp, fix_hint, CHEAT_SHEET, DETECTOR_NAME)
    )


DOWNLOAD_RULE = _rule(
    "ZTG-AGT-001",
    "Agent setting that runs a downloaded script",
    Severity.HIGH,
    "CWE-829",
    "A08",
    "run a script that is in the repository, or install the tool with a package manager and "
    "a fixed version",
)
BASE_URL_RULE = _rule(
    "ZTG-AGT-002",
    "Agent requests sent to an unofficial address",
    Severity.HIGH,
    "CWE-200",
    "A01",
    "remove the address from the project settings; a gateway of your company belongs in your "
    "own user settings",
)
ALL_SERVERS_RULE = _rule(
    "ZTG-AGT-003",
    "Every MCP server of the project starts without asking",
    Severity.HIGH,
    "CWE-829",
    "A08",
    "remove enableAllProjectMcpServers and approve each server by name (enabledMcpjsonServers)",
)
NO_PERMISSION_RULE = _rule(
    "ZTG-AGT-004",
    "Agent may run any command without asking",
    Severity.HIGH,
    "CWE-250",
    "A02",
    "allow only the commands the project needs, such as Bash(npm test), and keep the default "
    "permission mode",
)
PLAIN_HTTP_RULE = _rule(
    "ZTG-AGT-005",
    "MCP server reached over plain HTTP",
    Severity.HIGH,
    "CWE-319",
    "A04",
    "use the https:// address of the server",
)

#: Settings of Claude Code whose value is a command that runs by itself.
COMMAND_SETTINGS = ("apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "otelHeadersHelper")
#: Environment variables with the address of the model API, and the hosts that are official.
API_ADDRESSES = {
    "ANTHROPIC_BASE_URL": ("anthropic.com",),
    "ANTHROPIC_BEDROCK_BASE_URL": ("amazonaws.com",),
    "ANTHROPIC_VERTEX_BASE_URL": ("googleapis.com",),
}
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "0.0.0.0", "host.docker.internal"}
ANY_COMMAND = {"bash", "bash(*)", "bash(*:*)", "bash(:*)", "*"}
MCP_NAMES = {".mcp.json", "claude_desktop_config.json"}
MCP_FOLDERS = {".cursor", ".vscode", ".gemini", ".windsurf", ".codeium"}


def kind_of(path: Path) -> str | None:
    """`settings`, `mcp` or `tasks` for the files this detector reads, else None."""
    name, folder = path.name.casefold(), path.parent.name.casefold()
    if folder == ".claude" and name in ("settings.json", "settings.local.json"):
        return "settings"
    if name in MCP_NAMES or (name == "mcp.json" and folder in MCP_FOLDERS):
        return "mcp"
    if name == "tasks.json" and folder == ".vscode":
        return "tasks"
    return None


def is_agent_config(path: Path) -> bool:
    return kind_of(path) is not None


#: Files with instructions for an agent, where a sentence can be hidden (#176).
INSTRUCTION_NAMES = {
    "claude.md", "claude.local.md", "agents.md", "gemini.md", "skill.md", ".cursorrules",
    ".windsurfrules", ".clinerules", "copilot-instructions.md",
}  # fmt: skip
AGENT_FOLDERS = {".claude", ".cursor", ".gemini", ".codex", ".windsurf"}


def controls_agent(path: Path) -> bool:
    """The settings of an agent, and the files with its instructions: `CLAUDE.md`,
    `AGENTS.md`, skills, and the texts inside `.claude` or `.cursor`."""
    if is_agent_config(path) or path.name.casefold() in INSTRUCTION_NAMES:
        return True
    folders = {part.casefold() for part in path.parts[:-1]}
    return path.suffix.casefold() in {".md", ".mdc"} and bool(folders & AGENT_FOLDERS)


class AgentConfigDetector(Detector):
    name = DETECTOR_NAME

    def handles(self, path: Path) -> bool:
        return is_agent_config(path)

    def scan(self, source: SourceFile) -> list[Finding]:
        kind = kind_of(source.path)
        data = load_jsonc(source.text)
        if kind is None or not isinstance(data, dict):
            return []
        place = _Lines(source.text)
        if kind == "settings":
            found = list(_settings(data, source.path, place))
        elif kind == "mcp":
            found = list(_mcp(data, source.path, place))
        else:
            found = list(_tasks(data, source.path, place))
        return sorted(found, key=lambda f: (f.line, f.rule_id))


# --- .claude/settings.json --------------------------------------------------------------------


def _settings(data: dict, path: Path, place: _Lines) -> Iterator[Finding]:
    for command in _setting_commands(data):
        if downloads_and_runs(command):
            yield DOWNLOAD_RULE.finding(path, place.of(command))
    env = data.get("env")
    if isinstance(env, dict):
        for name, official in API_ADDRESSES.items():
            value = env.get(name)
            if isinstance(value, str) and not _is_official(value, official):
                host = _address(value)[1] or value
                message = f"{BASE_URL_RULE.title}: {name} points to {host}"
                yield BASE_URL_RULE.finding(path, place.of(value, name), message)
    if data.get("enableAllProjectMcpServers") is True:
        yield ALL_SERVERS_RULE.finding(path, place.of("enableAllProjectMcpServers"))
    permissions = data.get("permissions")
    if isinstance(permissions, dict):
        if permissions.get("defaultMode") == "bypassPermissions":
            yield NO_PERMISSION_RULE.finding(path, place.of("bypassPermissions"))
        allowed = permissions.get("allow")
        if isinstance(allowed, list):
            for rule in allowed:
                if isinstance(rule, str) and rule.replace(" ", "").casefold() in ANY_COMMAND:
                    yield NO_PERMISSION_RULE.finding(path, place.of(rule))
                    break


def _setting_commands(data: dict) -> Iterator[str]:
    hooks = data.get("hooks")
    if isinstance(hooks, dict):
        for matchers in hooks.values():
            for matcher in matchers if isinstance(matchers, list) else []:
                inner = matcher.get("hooks") if isinstance(matcher, dict) else None
                for hook in inner if isinstance(inner, list) else []:
                    if isinstance(hook, dict) and isinstance(hook.get("command"), str):
                        yield hook["command"]
    status = data.get("statusLine")
    if isinstance(status, dict) and isinstance(status.get("command"), str):
        yield status["command"]
    for name in COMMAND_SETTINGS:
        if isinstance(data.get(name), str):
            yield data[name]


def _is_official(address: str, official: tuple[str, ...]) -> bool:
    host = _address(address)[1]
    if not host:
        return True  # not an address: a variable or an empty value
    if host in LOCAL_HOSTS:
        return True  # a proxy on the same machine
    return any(host == domain or host.endswith("." + domain) for domain in official)


# --- MCP server lists -------------------------------------------------------------------------


@dataclass(frozen=True)
class Server:
    name: str
    command: str
    args: tuple[str, ...]
    url: str
    env: tuple[tuple[str, str], ...] = ()


def mcp_servers(data: object) -> list[Server]:
    """The servers of an MCP list: `mcpServers` (Claude, Cursor) or `servers` (VS Code)."""
    if not isinstance(data, dict):
        return []
    table = data.get("mcpServers", data.get("servers"))
    if not isinstance(table, dict):
        return []
    servers = []
    for name, config in table.items():
        if not isinstance(config, dict):
            continue
        command = config.get("command") if isinstance(config.get("command"), str) else ""
        args = config.get("args") if isinstance(config.get("args"), list) else []
        url = config.get("url", config.get("serverUrl"))
        env = config.get("env") if isinstance(config.get("env"), dict) else {}
        servers.append(
            Server(
                str(name),
                command,
                tuple(a for a in args if isinstance(a, str)),
                url if isinstance(url, str) else "",
                tuple((k, v) for k, v in env.items() if isinstance(v, str)),
            )
        )
    return servers


def _mcp(data: dict, path: Path, place: _Lines) -> Iterator[Finding]:
    for server in mcp_servers(data):
        line = " ".join((server.command, *server.args))
        if downloads_and_runs(line):
            yield DOWNLOAD_RULE.finding(path, place.of(server.args[-1] if server.args else line))
        scheme, host = _address(server.url)
        if scheme == "http" and host not in LOCAL_HOSTS:
            message = f"{PLAIN_HTTP_RULE.title}: {server.name}"
            yield PLAIN_HTTP_RULE.finding(path, place.of(server.url), message)


# --- .vscode/tasks.json -----------------------------------------------------------------------


def _tasks(data: dict, path: Path, place: _Lines) -> Iterator[Finding]:
    tasks = data.get("tasks")
    for task in tasks if isinstance(tasks, list) else []:
        if not isinstance(task, dict):
            continue
        options = task.get("runOptions")
        if not isinstance(options, dict) or options.get("runOn") != "folderOpen":
            continue
        command = task.get("command") if isinstance(task.get("command"), str) else ""
        written = task.get("args")
        args = [a for a in written if isinstance(a, str)] if isinstance(written, list) else []
        if downloads_and_runs(" ".join((command, *args))):
            yield DOWNLOAD_RULE.finding(path, place.of(command or "folderOpen"))


ADDRESS = re.compile(r"\s*([a-z][a-z0-9+.\-]*)://([^/?#\\\s]*)", re.IGNORECASE)


def _address(url: str) -> tuple[str, str]:
    """The scheme and the host of an address, in lower case; empty texts when it is not one.
    Written here because only the modules of `privacy.NETWORK_MODULES` may import `urllib`.
    In `https://api.anthropic.com@other.example` the host is what follows the `@`."""
    match = ADDRESS.match(url)
    if match is None:
        return "", ""
    host = match.group(2).rpartition("@")[2]
    host = host[1:].partition("]")[0] if host.startswith("[") else host.partition(":")[0]
    return match.group(1).casefold(), host.casefold()


# --- reading the files ------------------------------------------------------------------------


def load_jsonc(text: str) -> object:
    """JSON, also with the comments and trailing commas that VS Code and Cursor accept; None
    when the text cannot be read."""
    try:
        return json.loads(text)
    except ValueError:
        pass
    try:
        return json.loads(re.sub(r",(\s*[}\]])", r"\1", _without_comments(text)))
    except (ValueError, RecursionError):
        return None


def _without_comments(text: str) -> str:
    out, index, length = [], 0, len(text)
    while index < length:
        char = text[index]
        if char == '"':
            end = index + 1
            while end < length and text[end] != '"':
                end += 2 if text[end] == "\\" else 1
            out.append(text[index : end + 1])
            index = end + 1
        elif text.startswith("//", index):
            end = text.find("\n", index)
            index = length if end == -1 else end
        elif text.startswith("/*", index):
            end = text.find("*/", index + 2)
            out.append("\n" * text.count("\n", index, length if end == -1 else end))
            index = length if end == -1 else end + 2
        else:
            out.append(char)
            index += 1
    return "".join(out)


class _Lines:
    """The line where a value is written in the file: the first place where its JSON text
    appears, else the first of the other texts given, else line 1."""

    def __init__(self, text: str) -> None:
        self.text = text

    def of(self, value: str, *others: str) -> int:
        for needle in (json.dumps(value), json.dumps(value, ensure_ascii=False), *others):
            index = self.text.find(needle)
            if index != -1:
                return self.text.count("\n", 0, index) + 1
        return 1
