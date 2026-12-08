"""Remember for a few minutes that the network checks could not reach their servers (#94).

Without a network, every request waits for its whole timeout, and on Windows even a refused
connection does. The packages and vulnerabilities detectors each ask a server, one after the
other, so an edit of a dependency file took more than 4 seconds offline, on every edit.

When a detector cannot reach its server, it writes the time until which the network checks
are skipped to `offline.json` in the user cache folder. Until then, both detectors skip their
network lookups silently, as they always did offline, and answers already cached still count.
The file holds only that time, never a package name. `zero-token-guard doctor` asks the
servers itself and forgets the file when they answer.
"""

from __future__ import annotations

import json
import os
import tempfile
from collections.abc import Mapping
from pathlib import Path

from zero_token_guard.session import cache_dir

#: How long the network checks are skipped after a server could not be reached, in seconds.
OFFLINE_FOR = 300.0

FILE_NAME = "offline.json"


class NetworkMemory:
    """Whether the network checks were recently found offline. Never raises."""

    def __init__(self, path: Path | None) -> None:
        self.path = path

    @classmethod
    def default(cls, env: Mapping[str, str] | None = None) -> NetworkMemory:
        folder = cache_dir(env)
        return cls(folder / FILE_NAME if folder else None)

    def is_offline(self, now: float) -> bool:
        """True while a recent failure says the servers cannot be reached."""
        if self.path is None:
            return False
        try:
            until = float(json.loads(self.path.read_text(encoding="utf-8"))["until"])
        except (OSError, ValueError, KeyError, TypeError):
            return False
        # A time further away than OFFLINE_FOR comes from a clock that was changed: ignore it.
        return now < until <= now + OFFLINE_FOR

    def remember_offline(self, now: float) -> None:
        if self.path is None:
            return
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp = tempfile.mkstemp(dir=self.path.parent, suffix=".tmp")
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                json.dump({"version": 1, "until": now + OFFLINE_FOR}, stream)
            os.replace(tmp, self.path)
        except OSError:
            pass

    def forget(self) -> None:
        if self.path is None:
            return
        try:
            self.path.unlink(missing_ok=True)
        except OSError:
            pass
