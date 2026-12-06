"""Remember which findings the hook already reported in a Claude Code session.

The hook reports the same finding (same fingerprint) at most `repeat_limit` times per session,
then stays silent about it to save tokens. Manual scans and the pre-commit check never use
this memory, so a silenced finding is still caught before it is committed.

The memory is a small JSON file per session in the user's cache folder, outside the
repository. It holds only fingerprints (hashes) and counters, never code or secrets. Any
problem with it (no cache folder, unreadable or corrupted file) just disables the memory.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import tempfile
import time
from collections.abc import Iterable, Mapping
from pathlib import Path

from zero_token_guard.findings import Finding

DEFAULT_REPEAT_LIMIT = 2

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
    """Counts how many times each fingerprint was reported in one session."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.counts: dict[str, int] = {}
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            counts = data.get("counts", {}) if isinstance(data, dict) else {}
            self.counts = {k: v for k, v in counts.items() if isinstance(v, int)}
        except (OSError, ValueError, AttributeError):
            self.counts = {}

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

    def select(self, findings: Iterable[Finding], repeat_limit: int) -> list[Finding]:
        """Keep the findings reported fewer than `repeat_limit` times, and count them."""
        selected = []
        for finding in findings:
            key = finding.fingerprint
            if not key:
                selected.append(finding)
                continue
            seen = self.counts.get(key, 0)
            if seen < repeat_limit:
                selected.append(finding)
                self.counts[key] = seen + 1
        return selected

    def save(self) -> None:
        """Write the memory atomically and remove old sessions. Errors are ignored."""
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            data = json.dumps({"version": 1, "counts": self.counts})
            fd, tmp = tempfile.mkstemp(dir=self.path.parent, suffix=".tmp")
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                stream.write(data)
            os.replace(tmp, self.path)
            _remove_old_sessions(self.path.parent)
        except OSError:
            pass


def _remove_old_sessions(folder: Path) -> None:
    limit = time.time() - MAX_SESSION_AGE
    for entry in folder.glob("*.json"):
        try:
            if entry.stat().st_mtime < limit:
                entry.unlink()
        except OSError:
            pass
