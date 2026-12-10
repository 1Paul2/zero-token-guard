"""Remember the checks that failed, for `zero-token-guard doctor` (issue #197).

The hook never breaks the session: a check that fails or runs out of time ends in silence, which
looks the same as a clean file. So each failure leaves one line in `failures.jsonl`, in the user
cache folder, and `doctor` shows how many there were in the last days.

A line has the date, the name of the check and the kind of error, never the error message, code,
secrets or paths.
"""

from __future__ import annotations

import json
import time
from collections.abc import Iterable, Mapping

from zero_token_guard.session import cache_dir

FILE_NAME = "failures.jsonl"

#: How long a failure is shown, in seconds.
SHOWN_FOR = 7 * 24 * 3600
#: When the file is larger than this, only its last lines are kept.
MAX_BYTES = 20_000
KEPT_LINES = 100


def record(
    errors: Iterable[str], env: Mapping[str, str] | None = None, now: float | None = None
) -> None:
    """Add one line for each of `errors`, written as "check: kind of error". Never raises."""
    folder = cache_dir(env)
    if folder is None:
        return
    date = round(time.time() if now is None else now)
    lines = [json.dumps({"date": date, "error": error}) + "\n" for error in errors]
    if not lines:
        return
    path = folder / FILE_NAME
    try:
        folder.mkdir(parents=True, exist_ok=True)
        if path.is_file() and path.stat().st_size > MAX_BYTES:
            last = path.read_text(encoding="utf-8", errors="replace").splitlines()[-KEPT_LINES:]
            path.write_text("\n".join(last) + "\n", encoding="utf-8")
        # Hooks that fail at once may lose a line on Windows. It only changes the count.
        with path.open("a", encoding="utf-8") as stream:
            stream.write("".join(lines))
    except OSError:
        pass


def recent(
    env: Mapping[str, str] | None = None, now: float | None = None
) -> list[tuple[float, str]]:
    """The date and the text of the failures of the last days, the oldest first."""
    folder = cache_dir(env)
    if folder is None:
        return []
    now = time.time() if now is None else now
    try:
        text = (folder / FILE_NAME).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    found = []
    for line in text.splitlines():
        try:
            entry = json.loads(line)
            date, error = float(entry["date"]), entry["error"]
        except (ValueError, KeyError, TypeError):
            continue  # a damaged line only loses itself
        if isinstance(error, str) and now - SHOWN_FOR <= date <= now + 60:
            found.append((date, error))
    return found
