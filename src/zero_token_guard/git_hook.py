"""The pre-commit check (issue #28): `install --git-hook` and `uninstall --git-hook`.

The Claude Code hook only sees files that Claude edits. This git hook catches what you write
or paste yourself: before every `git commit` it runs `zero-token-guard scan --staged`, which
scans exactly what the commit records and checks the commit email (#29). Findings stop the
commit; `git commit --no-verify` skips the check once. If zero-token-guard is missing or the
scan cannot run, the commit goes through with a warning: the check never locks you out.

The hook is written to the folder git really uses (`git rev-parse --git-path hooks`, which
follows `core.hooksPath` and worktrees). An existing pre-commit hook is never overwritten:
it is renamed to `pre-commit.before-zero-token-guard` and our hook runs it first, whatever
language it is written in. `uninstall --git-hook` puts it back.

Users of the pre-commit framework can use `.pre-commit-hooks.yaml` instead.
"""

from __future__ import annotations

import os
import stat
from pathlib import Path

from zero_token_guard.install import EXECUTABLE, Result, SettingsError, program
from zero_token_guard.scan import ScanError, git

HOOK_NAME = "pre-commit"
PREVIOUS_NAME = "pre-commit.before-zero-token-guard"
#: Second line of our hook; how `install` and `uninstall` recognize it.
MARKER = "# zero-token-guard pre-commit check"

SCRIPT = """#!/bin/sh
{marker}: scans what this commit records.
# Skip it once: git commit --no-verify    Remove it: {executable} uninstall --git-hook
previous="$(dirname "$0")/{previous}"
if [ -x "$previous" ]; then
    "$previous" "$@" || exit $?
fi
if ! command -v {launcher} >/dev/null 2>&1; then
    echo "zero-token-guard: not found, so the pre-commit check did not run" >&2
    exit 0
fi
{program} scan --staged
status=$?
if [ "$status" -eq 2 ]; then
    echo "zero-token-guard: the pre-commit check could not run, so this commit was not checked" >&2
    exit 0
fi
exit "$status"
"""


def hooks_dir(cwd: Path) -> Path:
    """The folder git runs hooks from, for the repository at `cwd`."""
    try:
        output = git(["rev-parse", "--git-path", "hooks"], cwd)
    except ScanError as error:
        raise SettingsError(f"not a git repository, or git cannot run ({error})") from None
    return cwd / output.decode("utf-8").strip()


def script(start: str | None = None) -> str:
    """The hook script. `start` is how to launch zero-token-guard (see install.program)."""
    start = start or program()
    # The first word (a quoted path or a plain name) is what must exist on this machine.
    launcher = start[: start.index('"', 1) + 1] if start.startswith('"') else start.split()[0]
    return SCRIPT.format(
        marker=MARKER,
        executable=EXECUTABLE,
        previous=PREVIOUS_NAME,
        launcher=launcher,
        program=start,
    )


def is_ours(path: Path) -> bool:
    try:
        return MARKER in path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False


def install_git_hook(cwd: Path, start: str | None = None) -> Result:
    folder = hooks_dir(cwd)
    hook, previous = folder / HOOK_NAME, folder / PREVIOUS_NAME
    if is_ours(hook):
        return Result(hook, changed=False, message=f"the pre-commit check is already in {hook}")
    kept = ""
    try:
        folder.mkdir(parents=True, exist_ok=True)
        if hook.exists():
            if previous.exists():
                raise SettingsError(
                    f"{hook} exists and so does {previous}; move one of them away first, "
                    "nothing was changed"
                )
            hook.rename(previous)
            kept = (
                f"\nyour existing pre-commit hook still runs first; it was renamed {previous.name}"
            )
        with open(hook, "w", encoding="utf-8", newline="\n") as stream:  # sh needs LF
            stream.write(script(start))
        hook.chmod(hook.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    except OSError as error:
        raise SettingsError(f"{hook}: cannot be written ({type(error).__name__})") from None
    message = (
        f"installed the pre-commit check in {hook}: every git commit is scanned first "
        f"(skip it once with git commit --no-verify){kept}"
    )
    return Result(hook, True, message=message)


def uninstall_git_hook(cwd: Path) -> Result:
    folder = hooks_dir(cwd)
    hook, previous = folder / HOOK_NAME, folder / PREVIOUS_NAME
    if not is_ours(hook):
        return Result(
            hook, False, message=f"the pre-commit check is not in {hook}; nothing changed"
        )
    try:
        hook.unlink()
        restored = ""
        if previous.exists():
            os.replace(previous, hook)
            restored = "; your previous pre-commit hook is back in its place"
    except OSError as error:
        raise SettingsError(f"{hook}: cannot be changed ({type(error).__name__})") from None
    return Result(hook, True, message=f"removed the pre-commit check from {hook}{restored}")
