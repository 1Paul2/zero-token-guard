"""Claude Code hook entry point.

After a file-editing tool runs, Claude Code starts `zero-token-guard hook` and sends a JSON
payload on stdin (format documented in docs/hooks-notes.md). This module turns that payload
into the list of edited files.

Nothing here may break the user's session: any input it does not understand ends with exit 0
and no output.
"""

from __future__ import annotations

import json
import os
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any, BinaryIO

from zero_token_guard.detectors import default_detectors
from zero_token_guard.filters import FileFilter
from zero_token_guard.runner import scan_files

#: Tools that change files. MultiEdit is no longer documented but older versions still send it.
FILE_EDIT_TOOLS = frozenset({"Write", "Edit", "MultiEdit", "NotebookEdit"})

#: Fields of `tool_input` that hold the edited file, in order of preference.
PATH_FIELDS = ("file_path", "notebook_path")

EXIT_OK = 0


def parse_payload(raw: bytes) -> dict[str, Any] | None:
    """Decode the bytes read from stdin. Returns None unless they are a JSON object."""
    try:
        data = json.loads(raw.decode("utf-8-sig"))
    except (UnicodeDecodeError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def edited_paths(payload: Mapping[str, Any], env: Mapping[str, str] | None = None) -> list[Path]:
    """Return the file(s) edited by the tool call described in `payload`.

    Returns an empty list for other events, tools that do not edit files, or payloads
    without a usable path. Relative paths are resolved against the session's working
    directory.
    """
    event = payload.get("hook_event_name")
    if event is not None and event != "PostToolUse":
        return []
    if payload.get("tool_name") not in FILE_EDIT_TOOLS:
        return []
    tool_input = payload.get("tool_input")
    if not isinstance(tool_input, Mapping):
        return []

    for field in PATH_FIELDS:
        value = tool_input.get(field)
        if isinstance(value, str) and value.strip():
            path = Path(value)
            if not path.is_absolute():
                path = working_dir(payload, env) / path
            return [path]
    return []


def working_dir(payload: Mapping[str, Any], env: Mapping[str, str] | None = None) -> Path:
    """The directory relative paths refer to: the payload's `cwd`, else the project root."""
    cwd = payload.get("cwd")
    if isinstance(cwd, str) and cwd.strip():
        return Path(cwd)
    return project_root(env)


def project_root(env: Mapping[str, str] | None = None) -> Path:
    """The project where the session started (`CLAUDE_PROJECT_DIR`), else the current dir."""
    env = os.environ if env is None else env
    root = env.get("CLAUDE_PROJECT_DIR", "").strip()
    return Path(root) if root else Path.cwd()


def main(stdin: BinaryIO | None = None) -> int:
    """Entry point of `zero-token-guard hook`. Returns the process exit code."""
    stream = stdin if stdin is not None else sys.stdin.buffer
    try:
        payload = parse_payload(stream.read())
    except OSError:
        return EXIT_OK
    if payload is None:
        return EXIT_OK
    scan_files(files_to_scan(payload), default_detectors())
    return EXIT_OK


def files_to_scan(payload: Mapping[str, Any], env: Mapping[str, str] | None = None) -> list[Path]:
    """The edited files that pass the file filter (#7)."""
    file_filter = FileFilter(root=project_root(env))
    return [path for path in edited_paths(payload, env) if file_filter.should_scan(path)]
