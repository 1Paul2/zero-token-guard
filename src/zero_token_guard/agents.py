"""Adapters for AI coding agents other than Claude Code (issue #49).

Each agent sends its own JSON to the hook after a tool runs. The adapters only find the
edited files in it; everything else (scanning, the message, the exit code) is shared. The
research behind each one is in docs/other-agents.md.

- OpenAI Codex: event `PostToolUse`, tool `apply_patch`. The edited files are written inside
  the patch, in `tool_input.command`, on its `*** Add File:`, `*** Update File:` and
  `*** Move to:` lines. Exit 2 with the message on stderr is sent back to the model.
- Gemini CLI: event `AfterTool`, tools `write_file` and `replace`, with the path in
  `tool_input.file_path`. Exit 2 with the message on stderr replaces the tool result that
  the model sees, and the turn continues.

Claude Code payloads are not handled here: `adapted_paths` returns None for them.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

#: Codex's file editing tool, and the hook event that follows it.
CODEX_PATCH_TOOL = "apply_patch"
CODEX_EVENT = "PostToolUse"
#: Lines of a Codex patch that name a file left on disk after the patch (grammar in
#: codex-rs/apply-patch/src/parser.rs of the Codex repository).
PATCH_FILE_LINE = re.compile(
    r"^[ \t]*\*\*\* (?:Add File|Update File|Move to): (?P<path>.+?)[ \t]*\r?$", re.M
)

#: Gemini CLI's file editing tools, and the hook event that follows them.
GEMINI_EDIT_TOOLS = frozenset({"write_file", "replace"})
GEMINI_EVENT = "AfterTool"


def adapted_paths(payload: Mapping[str, Any]) -> list[str] | None:
    """The files edited by a Codex or Gemini CLI tool call, as written in the payload
    (absolute, or relative to its `cwd`). None when the payload comes from neither."""
    tool, event = payload.get("tool_name"), payload.get("hook_event_name")
    tool_input = payload.get("tool_input")
    if not isinstance(tool_input, Mapping):
        tool_input = {}
    if tool == CODEX_PATCH_TOOL and event in (None, CODEX_EVENT):
        return patch_paths(tool_input.get("command") or tool_input.get("input"))
    if tool in GEMINI_EDIT_TOOLS and event == GEMINI_EVENT:
        value = tool_input.get("file_path")
        return [value] if isinstance(value, str) and value.strip() else []
    return None


def patch_paths(patch: object) -> list[str]:
    """The files a Codex patch adds, changes or moves to, each once, in order. Deleted files
    are left out: there is nothing to scan. The patch may come as one text or as the
    command's arguments (`["apply_patch", "*** Begin Patch..."]`)."""
    if isinstance(patch, list):
        patch = "\n".join(part for part in patch if isinstance(part, str))
    if not isinstance(patch, str):
        return []
    return list(dict.fromkeys(m.group("path") for m in PATCH_FILE_LINE.finditer(patch)))
