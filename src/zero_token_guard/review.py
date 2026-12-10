"""Review the files changed in the session before Claude finishes (issue #117).

Each edit is checked on its own, and the same finding is reported only a few times. So a
problem that Claude ignored, or that came in through a command the hook could not follow, is
still there when Claude says it is done. Claude Code runs the hook at that moment too (`Stop`),
and this module scans once everything that changed.

- Nothing left: no output, so it costs no tokens.
- Something left: Claude continues once, with the list, to fix it or to tell the user.

The user can always finish: the same finding never continues a turn twice in a session, and a
turn that was already continued (`stop_hook_active`) always ends.

When a subagent finishes (`SubagentStop`), only the files that subagent changed are reviewed.
"""

from __future__ import annotations

import os
import re
import time
from collections.abc import Mapping, Sequence
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from zero_token_guard.session import SessionMemory
from zero_token_guard.shell_changes import changed_since

if TYPE_CHECKING:
    from zero_token_guard.config import Config
    from zero_token_guard.detectors import Detector

STOP_EVENTS = frozenset({"Stop", "SubagentStop"})

#: At most this many files are scanned, the most recent first, within the time budget.
MAX_REVIEWED = 200

#: Text after the list of problems.
ASK_NOTE = (
    "These are still in files changed during this session. Fix them, or tell the user why they "
    "stay.\n"
)

#: The time of the first message, read from the start of the transcript.
TIMESTAMP = re.compile(r'"timestamp"\s*:\s*"([0-9T:.\-]+Z?)"')
TRANSCRIPT_START = 100_000


def review(
    payload: Mapping[str, Any],
    env: Mapping[str, str] | None = None,
    config: Config | None = None,
    detectors: Sequence[Detector] | None = None,
) -> str:
    """The message for Claude when problems are left, or an empty string."""
    start = time.monotonic()
    if payload.get("stop_hook_active"):
        return ""
    memory = SessionMemory.for_session(payload.get("session_id"), env)
    paths = session_files(payload, memory, env)
    if not paths:
        return ""

    from zero_token_guard.config import load_config
    from zero_token_guard.findings import at_least
    from zero_token_guard.formatter import format_findings
    from zero_token_guard.hook import accepted, project_root
    from zero_token_guard.runner import scan_files

    root = project_root(env)
    if config is None:
        config = load_config(root, env)
    if not config.review_at_end:
        return ""
    files = accepted(paths, env, config)[:MAX_REVIEWED]
    active = config.detectors() if detectors is None else detectors
    result = scan_files(files, active, start + config.time_budget)
    if result.errors:
        from zero_token_guard.failures import record

        record(result.errors, env)
    findings = at_least(result.findings, config.min_severity)
    if memory is not None and findings:
        findings = memory.select(findings, repeat_limit=1, kind="stop")
        memory.save()
    message = format_findings(findings, root=root, limit=config.max_findings)
    return message + ASK_NOTE if message else ""


def session_files(
    payload: Mapping[str, Any],
    memory: SessionMemory | None,
    env: Mapping[str, str] | None = None,
) -> list[Path]:
    """The files changed in this session: those the hook saw, and those that git reports with a
    date after the session started. A subagent only answers for the files it changed."""
    from zero_token_guard.hook import project_root

    if payload.get("hook_event_name") == "SubagentStop":
        agent = payload.get("agent_id")
        if memory is None or not isinstance(agent, str) or not agent:
            return []
        return memory.files_of(project_root(env), agent)
    since = session_start(payload.get("transcript_path"))
    if since is None and memory is not None:
        since = memory.started
    found = changed_since(project_root(env), since) if since is not None else []
    seen = memory.files_of(project_root(env)) if memory is not None else []
    # The same file may come with two names: through a link, or a short Windows name.
    unique: dict[str, Path] = {}
    for path in (*found, *seen):
        unique.setdefault(os.path.normcase(os.path.realpath(path)), path)
    return list(unique.values())


def session_start(transcript: object) -> float | None:
    """When the session started, from its transcript. None when that cannot be known."""
    if not isinstance(transcript, str) or not transcript:
        return None
    try:
        with open(transcript, encoding="utf-8", errors="replace") as stream:
            match = TIMESTAMP.search(stream.read(TRANSCRIPT_START))
        return datetime.fromisoformat(match.group(1)).timestamp() if match else None
    except (OSError, ValueError, OverflowError):
        return None
