"""Run the installed hook on two small files, for `zero-token-guard doctor` (issue #197).

The hook in the settings can be in its place and not work: a broken installation also ends with
exit 0 and no output, like a clean file. So `doctor` starts it as Claude Code does, with a file
that has a known problem and with a clean one, in a temporary folder with the default settings.

The command comes from a settings file that can belong to somebody else's project. It is only
started when it is this installation, or the `zero-token-guard` of the PATH.
"""

from __future__ import annotations

import json
import os
import shlex
import shutil
import subprocess
import sys
import sysconfig
import tempfile
from collections.abc import Callable, Mapping
from pathlib import Path

from zero_token_guard.config import CONFIG_NAME
from zero_token_guard.install import EXECUTABLE
from zero_token_guard.session import CACHE_DIR_ENV

#: The known problem, and the rule that finds it.
VULNERABLE = "eval(input())\n"
RULE = "ZTG-PY-002"
CLEAN = "def add(a, b):\n    return a + b\n"

#: Seconds for each of the two runs. They take about 0.2.
TIMEOUT = 30


def trusted_start(
    command: str, cwd: Path, which: Callable[[str], str | None] = shutil.which
) -> list[str] | None:
    """`command` as a list ready to run, or None when it is another program."""
    try:
        words = shlex.split(command)
    except ValueError:
        return None
    if words == [EXECUTABLE, "hook"]:
        found = which(EXECUTABLE)
        if found is None:
            return None
        # On Windows the current folder is searched before the PATH, and a project can have a
        # program with this name.
        if _is_own_script(found) or not _is_inside(found, cwd):
            return [found, "hook"]
        return None
    if len(words) == 2 and words[1] == "hook" and _is_own_script(words[0]):
        return words
    if words[1:] == ["-m", "zero_token_guard", "hook"] and _same_file(words[0], sys.executable):
        return words
    return None


def run_hook_test(start: list[str], env: Mapping[str, str] | None = None) -> str:
    """What is wrong with the hook, or an empty string when it works."""
    with tempfile.TemporaryDirectory(prefix="ztg-doctor-", ignore_cleanup_errors=True) as tmp:
        folder = Path(tmp).resolve()
        # An empty config file: the user's own settings could turn the rule off.
        (folder / CONFIG_NAME).write_text("", encoding="utf-8")
        (folder / "bad.py").write_text(VULNERABLE, encoding="utf-8")
        (folder / "good.py").write_text(CLEAN, encoding="utf-8")
        env = dict(os.environ if env is None else env) | {
            "CLAUDE_PROJECT_DIR": str(folder),
            CACHE_DIR_ENV: str(folder / "cache"),
        }
        try:
            code, output = _run(start, folder, "bad.py", env)
            if code != 2 or RULE not in output:
                return f"a file with a known problem was not reported (exit {code})"
            code, output = _run(start, folder, "good.py", env)
            if code != 0 or output.strip():
                return f"a clean file was not accepted in silence (exit {code})"
        except (OSError, subprocess.SubprocessError) as error:
            return f"it could not run ({type(error).__name__})"
    return ""


def _run(start: list[str], folder: Path, name: str, env: Mapping[str, str]) -> tuple[int, str]:
    payload = {
        "hook_event_name": "PostToolUse",
        "tool_name": "Write",
        "cwd": str(folder),
        "tool_input": {"file_path": str(folder / name)},
    }
    done = subprocess.run(
        start,
        input=json.dumps(payload).encode("utf-8"),
        capture_output=True,
        cwd=folder,
        env=env,
        timeout=TIMEOUT,
        check=False,
    )
    return done.returncode, done.stderr.decode("utf-8", "replace")


def _is_own_script(program: str) -> bool:
    """True for the program installed next to this Python."""
    folder = Path(sysconfig.get_path("scripts"))
    return any(_same_file(program, folder / name) for name in (EXECUTABLE, f"{EXECUTABLE}.exe"))


def _same_file(one: str | Path, other: str | Path) -> bool:
    try:
        return os.path.samefile(one, other)
    except OSError:
        return False


def _is_inside(program: str, folder: Path) -> bool:
    try:
        return Path(program).resolve().is_relative_to(folder.resolve())
    except OSError:
        return True
