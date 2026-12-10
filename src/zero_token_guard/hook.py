"""Claude Code hook entry point.

After a file-editing tool or a shell command runs, Claude Code starts `zero-token-guard hook`
and sends a JSON payload on stdin (format documented in docs/hooks-notes.md). This module finds
the changed files, scans them and reports the result through the exit code.

Before a shell command that installs packages it runs too (`PreToolUse`), and checks those
packages first (installs.py). When Claude is about to finish (`Stop`), every file changed in the
session is reviewed once (review.py).

Nothing here may break the user's session: any input it does not understand, and any internal
error, ends with exit 0 and no output.

The detectors are imported only when there is a file to scan. Most shell commands change
nothing, and loading the detectors is most of the time the hook takes.
"""

from __future__ import annotations

import io
import json
import os
import sys
import time
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any, BinaryIO

from zero_token_guard.agents import adapted_paths
from zero_token_guard.shell_changes import MAX_FILES, SHELL_TOOLS, SLACK, changed_files

if TYPE_CHECKING:
    from zero_token_guard.config import Config
    from zero_token_guard.detectors import Detector
    from zero_token_guard.findings import Severity

#: Marks a `main` argument that was not given, so its value comes from the config file.
FROM_CONFIG: Any = object()

#: Tools that change files. MultiEdit is no longer documented but older versions still send it.
FILE_EDIT_TOOLS = frozenset({"Write", "Edit", "MultiEdit", "NotebookEdit"})

#: Fields of `tool_input` that hold the edited file, in order of preference.
PATH_FIELDS = ("file_path", "notebook_path")

#: Clean, or nothing to do. Claude Code shows nothing to Claude.
EXIT_OK = 0
#: Findings. Claude Code shows stderr to Claude (docs/hooks-notes.md, section 4).
EXIT_FINDINGS = 2

#: The single warning line written on exit 0 is cut to this many characters.
MAX_WARNING_LENGTH = 200


def parse_payload(raw: bytes) -> dict[str, Any] | None:
    """Decode the bytes read from stdin. Returns None unless they are a JSON object."""
    try:
        data = json.loads(raw.decode("utf-8-sig"))
    except (UnicodeDecodeError, ValueError):
        return None
    return data if isinstance(data, dict) else None


# Correccion - Poll: los archivos cambiados por un comando de terminal tambien se escanean
def edited_paths(payload: Mapping[str, Any], env: Mapping[str, str] | None = None) -> list[Path]:
    """Return the file(s) edited by the tool call described in `payload`.

    Returns an empty list for other events, tools that do not edit files, or payloads
    without a usable path. Relative paths are resolved against the session's working
    directory. Codex and Gemini CLI payloads are read by their adapters (`agents.py`), and
    the files a shell command changed are found by `shell_changes.py`.
    """
    adapted = adapted_paths(payload)
    if adapted is not None:
        return [_resolve(Path(value), payload, env) for value in adapted]
    event = payload.get("hook_event_name")
    if event is not None and event != "PostToolUse":
        return []
    if payload.get("tool_name") in SHELL_TOOLS:
        return changed_files(payload, working_dir(payload, env))
    if payload.get("tool_name") not in FILE_EDIT_TOOLS:
        return []
    tool_input = payload.get("tool_input")
    if not isinstance(tool_input, Mapping):
        return []

    for field in PATH_FIELDS:
        value = tool_input.get(field)
        if isinstance(value, str) and value.strip():
            return [_resolve(Path(value), payload, env)]
    return []


def _resolve(path: Path, payload: Mapping[str, Any], env: Mapping[str, str] | None) -> Path:
    return path if path.is_absolute() else working_dir(payload, env) / path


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
    time_budget: float = FROM_CONFIG,
    repeat_limit: int | None = FROM_CONFIG,
    min_severity: Severity = FROM_CONFIG,
    config: Config | None = None,
) -> int:
    """Entry point of `zero-token-guard hook`. Returns the process exit code.

    - No findings: exit 0 and print nothing, so Claude never notices (zero tokens).
    - Findings: exit 2 and write the compact message to stderr. For `PostToolUse`, Claude
      Code shows that stderr to Claude ("Shows stderr to Claude; the tool already ran").
    - A check that failed or ran out of time, or any internal error: exit 0 with at most one
      short warning line. With exit 0 Claude never sees stderr, so this costs no tokens; it
      only helps the user when debugging hooks.

    Only findings of `min_severity` or higher are reported (high and critical by default).
    The same finding is reported at most `repeat_limit` times per session (None disables
    this memory, see `session.py`). Arguments that are not given come from the config file
    (`config.py`), read from the project root or the home folder.
    """
    out = stderr if stderr is not None else _stderr_bytes()
    try:
        start = time.monotonic()
        stream = stdin if stdin is not None else sys.stdin.buffer
        payload = parse_payload(stream.read())
        if payload is None:
            return EXIT_OK
        if payload.get("hook_event_name") == "PreToolUse":
            return _before_command(payload, out, env, config)
        if payload.get("hook_event_name") in ("Stop", "SubagentStop"):
            return _at_the_end(payload, out, env, config, detectors)
        paths = edited_paths(payload, env)
        if not paths:
            return EXIT_OK

        from zero_token_guard.config import load_config
        from zero_token_guard.findings import at_least
        from zero_token_guard.formatter import format_findings
        from zero_token_guard.runner import scan_files
        from zero_token_guard.session import SessionMemory

        if config is None:
            config = load_config(project_root(env), env)
        if time_budget is FROM_CONFIG:
            time_budget = config.time_budget
        if repeat_limit is FROM_CONFIG:
            repeat_limit = config.repeat_limit
        if min_severity is FROM_CONFIG:
            min_severity = config.min_severity
        active = config.detectors() if detectors is None else detectors
        files = accepted(paths, env, config)
        result = scan_files(files[:MAX_FILES], active, start + time_budget)
        _remember_failures(result.errors, env)
        if len(files) > MAX_FILES:
            result.errors.append(f"{len(files) - MAX_FILES} more changed files")
        # The threshold comes first, so findings below it never use up the repeat limit.
        findings = at_least(result.findings, min_severity)
        memory = SessionMemory.for_session(payload.get("session_id"), env)
        if memory is not None:
            if config.review_at_end:
                agent = payload.get("agent_id")
                memory.record(files, project_root(env), agent, _started(payload))
            if repeat_limit is not None:
                findings = memory.select(findings, repeat_limit)
            if memory.changed:
                memory.save()
        message = format_findings(findings, root=project_root(env), limit=config.max_findings)
        if message:
            _write(out, message)
            return EXIT_FINDINGS
        warnings = [config.warning()] if config.problems else []
        if result.errors:
            warnings.append(f"some checks did not run ({', '.join(result.errors)})")
        if result.broken:
            # Normal while a file is half written, so Claude is not told: it costs no tokens.
            warnings.append(f"syntax error in {len(result.broken)} file(s), checked in part")
        if warnings:
            _warn(out, "; ".join(warnings))
        return EXIT_OK
    except Exception as exc:  # never break the user's session
        _remember_failures([f"hook: {type(exc).__name__}"], env)
        _warn(out, f"internal error ({type(exc).__name__}), the edit was not scanned")
        return EXIT_OK


def _remember_failures(errors: Sequence[str], env: Mapping[str, str] | None) -> None:
    """Keep them for `doctor`, the only place where the user can see them. Never raises."""
    if not errors:
        return
    try:
        from zero_token_guard.failures import record

        record(errors, env)
    except Exception:
        pass


def _before_command(
    payload: Mapping[str, Any],
    out: BinaryIO,
    env: Mapping[str, str] | None,
    config: Config | None,
) -> int:
    """Exit 2 stops the command, and Claude Code shows stderr to Claude as the reason."""
    if payload.get("tool_name") not in SHELL_TOOLS:
        return EXIT_OK
    from zero_token_guard.installs import refusal

    message = refusal(payload, working_dir(payload, env), env, config)
    if not message:
        return EXIT_OK
    _write(out, message)
    return EXIT_FINDINGS


def _at_the_end(
    payload: Mapping[str, Any],
    out: BinaryIO,
    env: Mapping[str, str] | None,
    config: Config | None,
    detectors: Sequence[Detector] | None,
) -> int:
    """Exit 2 makes Claude continue, with stderr as the reason."""
    from zero_token_guard.review import review

    message = review(payload, env, config, detectors)
    if not message:
        return EXIT_OK
    _write(out, message)
    return EXIT_FINDINGS


def _started(payload: Mapping[str, Any]) -> float:
    """When the tool call of `payload` started, more or less."""
    duration = payload.get("duration_ms")
    known = isinstance(duration, int | float) and not isinstance(duration, bool)
    return time.time() - (duration / 1000 if known else 0) - SLACK


def _stderr_bytes() -> BinaryIO:
    """The binary stderr, or a throwaway buffer when there is none (e.g. under pythonw)."""
    return getattr(sys.stderr, "buffer", None) or io.BytesIO()


def _write(out: BinaryIO, text: str) -> None:
    # Always UTF-8: the console encoding on Windows cannot show every file name.
    out.write(text.encode("utf-8"))
    out.flush()


def _warn(out: BinaryIO, text: str) -> None:
    """Write one short warning line. Never raises: a broken stderr must not change the exit."""
    line = f"zero-token-guard: {text}"
    if len(line) > MAX_WARNING_LENGTH:
        line = line[: MAX_WARNING_LENGTH - 3] + "..."
    try:
        _write(out, line + "\n")
    except Exception:
        pass


def files_to_scan(
    payload: Mapping[str, Any],
    env: Mapping[str, str] | None = None,
    config: Config | None = None,
) -> list[Path]:
    """The edited files that pass the file filter."""
    return accepted(edited_paths(payload, env), env, config)


def accepted(
    paths: Sequence[Path],
    env: Mapping[str, str] | None = None,
    config: Config | None = None,
) -> list[Path]:
    """The files that pass the file filter (#7), with the config's ignore patterns and size
    limit."""
    from zero_token_guard.config import Config
    from zero_token_guard.filters import FileFilter

    config = config or Config()
    file_filter = FileFilter(
        root=project_root(env), ignore_patterns=config.ignore, max_bytes=config.max_file_size
    )
    return [path for path in paths if file_filter.should_scan(path)]
