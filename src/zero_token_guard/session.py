"""Remember which findings the hook already reported in a Claude Code session.

The hook reports the same finding (same fingerprint) at most `repeat_limit` times per session,
then stays silent about it to save tokens. Manual scans and the pre-commit check never use
this memory, so a silenced finding is still caught before it is committed.

It also remembers which files the hook saw change, for the review at the end (`review.py`).

The memory is a small JSON file per session in the user's cache folder, outside the
repository. It holds only fingerprints (hashes), counters and the paths of those files inside the
project, never code, secrets or the folder of the project, which often has the user's name. Any
problem with it (no cache folder, unreadable or corrupted file) just disables the memory.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import time
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from zero_token_guard.findings import Finding

DEFAULT_REPEAT_LIMIT = 2

#: At most this many changed files are remembered per session.
MAX_FILES_SEEN = 1_000

#: Session files not touched for this long are deleted.
MAX_SESSION_AGE = 7 * 24 * 3600

CACHE_DIR_ENV = "ZERO_TOKEN_GUARD_CACHE_DIR"


def cache_dir(env: Mapping[str, str] | None = None) -> Path | None:
    """The tool's cache folder for this user and operating system."""
    env = os.environ if env is None else env
    if env.get(CACHE_DIR_ENV):
        return Path(env[CACHE_DIR_ENV])
    if sys.platform == "win32":
        base = env.get("LOCALAPPDATA")
        return Path(base) / "zero-token-guard" / "Cache" if base else None
    home = env.get("HOME")
    if sys.platform == "darwin":
        return Path(home) / "Library" / "Caches" / "zero-token-guard" if home else None
    if env.get("XDG_CACHE_HOME"):
        return Path(env["XDG_CACHE_HOME"]) / "zero-token-guard"
    return Path(home) / ".cache" / "zero-token-guard" if home else None


class SessionMemory:
    """Counts how many times each fingerprint was reported in one session, and keeps the files
    that changed in it."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.counts: dict[str, int] = {}
        #: Path of each changed file in the project, and the subagent that changed it ("" for
        #: the main one).
        self.files: dict[str, str] = {}
        #: When the first change was seen.
        self.started: float | None = None
        #: True when something is not on disk yet.
        self.changed = False
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            counts = data.get("counts", {}) if isinstance(data, dict) else {}
            self.counts = {k: v for k, v in counts.items() if isinstance(v, int)}
            self.files = {k: v for k, v in data.get("files", {}).items() if isinstance(v, str)}
            started = data.get("started")
            self.started = float(started) if isinstance(started, int | float) else None
        except (OSError, ValueError, AttributeError):
            self.counts, self.files = {}, {}

    @classmethod
    def for_session(
        cls, session_id: object, env: Mapping[str, str] | None = None
    ) -> SessionMemory | None:
        """The memory of `session_id`, or None when it cannot be used."""
        folder = cache_dir(env)
        if not isinstance(session_id, str) or not session_id.strip() or folder is None:
            return None
        name = hashlib.sha256(session_id.encode("utf-8")).hexdigest()[:32] + ".json"
        return cls(folder / "sessions" / name)

    def record(self, files: Iterable[Path], root: Path, agent: object, since: float) -> None:
        """Remember the `files` of the project `root`, changed after `since` by the subagent
        `agent` (None: no subagent)."""
        if self.started is None:
            self.started, self.changed = since, True
        owner = agent if isinstance(agent, str) else ""
        for file in files:
            path = _inside(file, root)
            if path is None:
                continue
            if self.files.get(path) != owner and len(self.files) < MAX_FILES_SEEN:
                self.files[path] = owner
                self.changed = True

    def files_of(self, root: Path, agent: str | None = None) -> list[Path]:
        """The remembered files: all of them, or those of one subagent."""
        return [root / path for path, owner in self.files.items() if agent in (None, owner)]

    def select(
        self, findings: Iterable[Finding], repeat_limit: int, kind: str = ""
    ) -> list[Finding]:
        """Keep the findings reported fewer than `repeat_limit` times, and count them. Each
        `kind` of report has its own count."""
        selected = []
        for finding in findings:
            key = finding.fingerprint
            if not key:
                selected.append(finding)
                continue
            key = f"{kind}:{key}" if kind else key
            seen = self.counts.get(key, 0)
            if seen < repeat_limit:
                selected.append(finding)
                self.counts[key] = seen + 1
                self.changed = True
        return selected

    def save(self) -> None:
        """Write the memory atomically and remove old sessions. Errors are ignored."""
        import tempfile  # slow to load, and most runs have nothing to write

        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            memory = {"version": 1, "counts": self.counts, "files": self.files}
            data = json.dumps(memory | {"started": self.started})
            fd, tmp = tempfile.mkstemp(dir=self.path.parent, suffix=".tmp")
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                stream.write(data)
            os.replace(tmp, self.path)
            _remove_old_sessions(self.path.parent)
        except OSError:
            pass


def _inside(file: Path, root: Path) -> str | None:
    """`file` as a path from `root`, or None when it is outside. Both may be written in two
    ways, such as `/var` and `/private/var` on macOS."""
    try:
        return file.relative_to(root).as_posix()
    except ValueError:
        pass
    try:
        return file.resolve().relative_to(root.resolve()).as_posix()
    except (OSError, ValueError):
        return None


def _remove_old_sessions(folder: Path) -> None:
    limit = time.time() - MAX_SESSION_AGE
    for entry in folder.glob("*.json"):
        try:
            if entry.stat().st_mtime < limit:
                entry.unlink()
        except OSError:
            pass
