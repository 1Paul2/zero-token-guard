"""Claude Code hook entry point.

After a file-editing tool runs, Claude Code starts `zero-token-guard hook` and sends a JSON
payload on stdin (format documented in docs/hooks-notes.md). This module finds the edited
files, scans them and reports the result through the exit code.

Nothing here may break the user's session: any input it does not understand, and any internal
error, ends with exit 0 and no output.
"""

from __future__ import annotations

import json
import os
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, BinaryIO

from zero_token_guard.detectors import Detector, default_detectors
from zero_token_guard.filters import FileFilter
from zero_token_guard.formatter import format_findings
from zero_token_guard.runner import scan_files

#: Tools that change files. MultiEdit is no longer documented but older versions still send it.
FILE_EDIT_TOOLS = frozenset({"Write", "Edit", "MultiEdit", "NotebookEdit"})

#: Fields of `tool_input` that hold the edited file, in order of preference.
PATH_FIELDS = ("file_path", "notebook_path")

#: Clean, or nothing to do. Claude Code shows nothing to Claude.
EXIT_OK = 0
#: Findings. Claude Code shows stderr to Claude (docs/hooks-notes.md, section 4).
EXIT_FINDINGS = 2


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


def main(
    stdin: BinaryIO | None = None,
    stderr: BinaryIO | None = None,
    detectors: Sequence[Detector] | None = None,
    env: Mapping[str, str] | None = None,
) -> int:
    """Entry point of `zero-token-guard hook`. Returns the process exit code.

    - No findings: exit 0 and print nothing, so Claude never notices (zero tokens).
    - Findings: exit 2 and write the compact message to stderr. For `PostToolUse`, Claude
      Code shows that stderr to Claude ("Shows stderr to Claude; the tool already ran").
    - Anything unexpected: exit 0, so the hook can never break the session. Issue #11 adds
      time limits and a short warning on top of this.
    """
    try:
        stream = stdin if stdin is not None else sys.stdin.buffer
        payload = parse_payload(stream.read())
        if payload is None:
            return EXIT_OK
        active = default_detectors() if detectors is None else detectors
        result = scan_files(files_to_scan(payload, env), active)
        message = format_findings(result.findings, root=project_root(env))
        if not message:
            return EXIT_OK
        out = stderr if stderr is not None else sys.stderr.buffer
        # Always UTF-8: the console encoding on Windows cannot show every file name.
        out.write(message.encode("utf-8"))
        out.flush()
        return EXIT_FINDINGS
    except Exception:  # never break the user's session (see #11)
        return EXIT_OK


def files_to_scan(payload: Mapping[str, Any], env: Mapping[str, str] | None = None) -> list[Path]:
    """The edited files that pass the file filter (#7)."""
    file_filter = FileFilter(root=project_root(env))
    return [path for path in edited_paths(payload, env) if file_filter.should_scan(path)]
