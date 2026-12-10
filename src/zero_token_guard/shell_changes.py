"""Find the files that a shell command changed (issue #115).

Claude Code runs the hook after `Bash` and `PowerShell` too, but their payload has the command,
not the files. A file written with `cat > app.py`, `sed -i` or a code generator would not be
scanned. There are three ways to know which files changed, from best to worst:

1. `tool_response.bashEditDiff`: Claude Code's own list. It is only sent when the user turns on
   `bashEditDiffEnabled`, or in some permission modes (docs/hooks-notes.md, section 10).
2. `git status`: the files that are new or different from the last commit. Those written while
   the command ran, according to their date and the `duration_ms` of the payload, are its own.
3. Outside a git repository, a short walk through the folder, with the same dates.

Files ignored by git are left out on purpose: they are usually built or downloaded. A file
that a command copies with its old date can be missed.

This runs after every command, and most commands change nothing. So this module only imports
what it needs, and the detectors are loaded later, only when there is something to scan.
"""

from __future__ import annotations

import os
import re
import stat
import subprocess
import time
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

SHELL_TOOLS = frozenset({"Bash", "PowerShell"})

#: At most this many files of one command are scanned, the most recent first. A command that
#: changes more is usually a formatter or a project generator.
MAX_FILES = 50

#: `git status` gets this long, in seconds, so a huge repository cannot use the time budget.
GIT_TIMEOUT = 2.0
#: Limits of the walk in a folder without git: entries, and seconds.
MAX_ENTRIES = 5_000
MAX_WALK_TIME = 0.5

#: Time between the end of the command and the start of this process, and the precision of the
#: dates of some file systems.
SLACK = 2.0
#: Length of a command whose payload has no `duration_ms` (other agents).
UNKNOWN_DURATION = 10.0

#: Folders never entered by the walk. The complete list is in filters.py, which is applied
#: later; these are the ones large enough to matter here.
HEAVY_FOLDERS = frozenset(
    {".git", "node_modules", "venv", ".venv", "site-packages", "__pycache__", "dist", "build"}
)

#: Commands that only read. A command made of these alone, without `>`, changes no file.
READ_ONLY = frozenset(
    {
        "cat", "cd", "date", "df", "diff", "du", "echo", "file", "grep", "head", "ls",
        "printf", "ps", "pwd", "rg", "sleep", "stat", "tail", "test", "tree", "true", "type",
        "uname", "wc", "whereis", "which", "whoami",
        "Get-ChildItem", "Get-Content", "Get-Location", "Get-Process", "Select-String",
        "Test-Path", "Write-Output", "Write-Host",
    }
)  # fmt: skip
READ_ONLY_GIT = re.compile(r"^git\s+(?:status|log|diff|show|branch|rev-parse|remote|blame)\b")
SEPARATOR = re.compile(r"\s*(?:&&|\|\||;|\||\n)\s*")


def only_reads(command: object) -> bool:
    """True for commands that clearly change no file: `ls -la`, `git status && cat a.txt`.
    Anything else, or anything hard to read (`$(...)`, backticks), counts as a change."""
    if not isinstance(command, str) or not command.strip():
        return False
    if re.search(r"[>`&]|\$\(|--output", command.replace("&&", ";")):
        return False
    return all(
        part.split(maxsplit=1)[0] in READ_ONLY or READ_ONLY_GIT.match(part)
        for part in SEPARATOR.split(command.strip())
        if part
    )


def changed_files(payload: Mapping[str, Any], folder: Path, now: float | None = None) -> list[Path]:
    """The files changed by the shell command in `payload`, the most recent first. `folder` is
    the working folder of the session. Never raises: without an answer the list is empty."""
    tool_input = payload.get("tool_input")
    command = tool_input.get("command") if isinstance(tool_input, Mapping) else None
    if only_reads(command):
        return []
    listed = _listed_by_claude_code(payload.get("tool_response"), folder)
    if listed is not None:
        return _newest_first(listed, since=None)
    now = time.time() if now is None else now
    duration = payload.get("duration_ms")
    known = isinstance(duration, int | float) and not isinstance(duration, bool) and duration >= 0
    since = now - (duration / 1000 if known else UNKNOWN_DURATION) - SLACK
    return changed_since(folder, since)


def changed_since(folder: Path, since: float) -> list[Path]:
    """The new and modified files with a date after `since`, the most recent first."""
    root = _git_root(folder)
    candidates = _walk(folder) if root is None else _git_status(root)
    return _newest_first(candidates, since)


def _listed_by_claude_code(response: object, folder: Path) -> list[Path] | None:
    """The files of `bashEditDiff`, or None when Claude Code did not record them all."""
    diff = response.get("bashEditDiff") if isinstance(response, Mapping) else None
    if not isinstance(diff, Mapping):
        return None
    if diff.get("skipped") is True:
        return []  # `git checkout`, `git stash`: the files come from the repository
    files = diff.get("changedFiles")
    if diff.get("unavailable") is True or not isinstance(files, list):
        return None
    return [folder / name for name in files if isinstance(name, str) and name.strip()]


def _git_root(folder: Path) -> Path | None:
    """The repository `folder` is in. `.git` is a file in worktrees and submodules."""
    for parent in (folder, *folder.parents):
        if (parent / ".git").exists():
            return parent
    return None


def _git_status(root: Path) -> list[Path]:
    """New and modified files, without the ignored ones."""
    command = [
        "git",
        "--no-optional-locks",  # never in the way of the user's own git commands
        "-c", "core.fsmonitor=false",  # a repository can set this to a program to run
        "status", "--porcelain", "-z", "--untracked-files=all", "--no-renames",
    ]  # fmt: skip
    try:
        done = subprocess.run(
            command, cwd=root, capture_output=True, timeout=GIT_TIMEOUT, check=False
        )
    except (OSError, subprocess.TimeoutExpired):
        return []
    entries = done.stdout.decode("utf-8", "surrogateescape").split("\0")
    return [root / entry[3:] for entry in entries if len(entry) > 3]


def _walk(folder: Path) -> list[Path]:
    """The files under `folder`, up to a number of entries and a short time."""
    found: list[Path] = []
    pending, seen = [str(folder)], 0
    deadline = time.monotonic() + MAX_WALK_TIME
    while pending and seen < MAX_ENTRIES and time.monotonic() < deadline:
        try:
            with os.scandir(pending.pop(0)) as entries:
                for entry in entries:
                    seen += 1
                    if entry.is_dir(follow_symlinks=False):
                        if entry.name.casefold() not in HEAVY_FOLDERS:
                            pending.append(entry.path)
                    elif entry.is_file(follow_symlinks=False):
                        found.append(Path(entry.path))
        except OSError:
            continue
    return found


def _newest_first(paths: Iterable[Path], since: float | None) -> list[Path]:
    """The files that still exist, changed after `since` (None: all of them)."""
    dated = []
    for path in paths:
        try:
            info = path.stat()
        except (OSError, ValueError):
            continue  # deleted by the command, or a name this system cannot read
        if not stat.S_ISREG(info.st_mode):
            continue  # git lists a repository inside this one as a folder
        # The second date also sees files moved or extracted with their old date (the change
        # of the entry on Linux and macOS, the creation on Windows).
        changed = max(info.st_mtime, info.st_ctime)
        if since is None or changed >= since:
            dated.append((changed, path))
    return [path for _, path in sorted(dated, key=lambda item: (-item[0], str(item[1])))]
