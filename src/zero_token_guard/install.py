"""`zero-token-guard install` and `uninstall`: Claude Code's settings (issues #23, #24, #26).

Two locations (docs/hooks-notes.md): the project's `.claude/settings.json` (the default,
`--project`) protects one project; the user's settings (`--global`) protect every project.

The hook entries (format checked in docs/hooks-notes.md):

    {"hooks": {
      "PostToolUse": [{
        "matcher": "Write|Edit|MultiEdit|NotebookEdit|Bash|PowerShell",
        "hooks": [{"type": "command", "command": "zero-token-guard hook", "timeout": 30}]
      }],
      "PreToolUse": [{
        "matcher": "Bash|PowerShell",
        "hooks": [{"type": "command", "if": "Bash(np*)", "command": ..., "timeout": 30}, ...]
      }],
      "Stop": [{"hooks": [{"type": "command", "command": ..., "timeout": 30}]}],
      "SubagentStop": [the same]
    }}

The second one checks packages before they are installed (#116). Its `if` filters keep every
other command from starting the hook. The last two review the changed files before Claude, or a
subagent, finishes (#117).

The settings file is merged, never replaced: other settings and other hooks stay as they
are, our entry is never added twice, and the file is backed up before it changes. A file
that is not valid JSON is left untouched.
"""

from __future__ import annotations

import codecs
import json
import os
import re
import shutil
import sys
import sysconfig
import tempfile
import time
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from zero_token_guard.config import home_dir
from zero_token_guard.limits import HOOK_TIMEOUT

HOOK_EVENT = "PostToolUse"
MATCHER = "Write|Edit|MultiEdit|NotebookEdit|Bash|PowerShell"
#: What earlier versions registered: files changed by shell commands were not scanned (#115).
#: `install` replaces these. Any other matcher was chosen by the user and stays.
OLD_MATCHERS = frozenset({"Write|Edit|MultiEdit|NotebookEdit"})
HOOK_COMMAND = "zero-token-guard hook"
EXECUTABLE = "zero-token-guard"

#: The events when Claude, or a subagent, is about to finish (review.py).
STOP_EVENTS = ("Stop", "SubagentStop")
#: The event before a shell command, for the packages it installs (installs.py).
INSTALL_EVENT = "PreToolUse"
SHELLS = ("Bash", "PowerShell")
#: The commands that may install packages: one filter for each, as `if` holds a single rule.
#: They say only the start of the program's name because Claude Code also runs the longer ones,
#: such as `npm install *`, for every command with `$(...)` in it. The first one looks
#: anywhere: `python -m pip`, `.venv/bin/pip`, `pipx`.
INSTALL_FILTERS = ("*pip*", "np*", "pnp*", "yarn*", "bun*", "uv*", "poetry*")
#: Moves Claude Code's user folder (settings, history, plugins) away from `~/.claude`.
CONFIG_DIR_ENV = "CLAUDE_CONFIG_DIR"


class SettingsError(Exception):
    """The settings file cannot be changed safely; the message is shown to the user."""


@dataclass(frozen=True)
class Result:
    """What `install` did. `changed` is False when the hook was already installed."""

    path: Path
    changed: bool
    backup: Path | None = None
    command: str = HOOK_COMMAND
    message: str = ""


def project_settings(project: Path) -> Path:
    """Settings for one project (`install --project`, the default)."""
    return project / ".claude" / "settings.json"


def global_settings(env: Mapping[str, str] | None = None) -> Path:
    """Claude Code's user settings, read in every project (`install --global`).

    `~/.claude/settings.json`; on Windows `~` is `%USERPROFILE%`. If `CLAUDE_CONFIG_DIR` is
    set, Claude Code keeps its settings in that folder instead.
    """
    env = os.environ if env is None else env
    folder = env.get(CONFIG_DIR_ENV)
    if folder:
        return Path(folder).expanduser() / "settings.json"
    return (home_dir(env) or Path.home()) / ".claude" / "settings.json"


#: Shown when the hook has to be registered with a long command.
PATH_NOTE = (
    "note: {executable} is not on your PATH, so the hook uses a longer command; Claude Code "
    "repeats it before every report, which costs a few tokens. Add {folder} to your PATH "
    "and run install again to use the short one."
)
#: Shown when the path had to be quoted (see shell_path).
QUOTED_NOTE = (
    "note: its path has spaces, so this command runs in Git Bash but not in PowerShell, "
    "which Claude Code uses when Git Bash is not installed; adding the folder to your PATH "
    "avoids it."
)


#: Characters that make a path need quotes in Git Bash or in PowerShell.
NEEDS_QUOTES = re.compile(r"[\s\"'`$&|;<>(){}]")


def _short_folder(path: Path) -> str | None:
    """`path` with its folder in the short Windows form (`C:/Users/JUANPE~1/...`), which has
    no spaces. The file name is kept long, so the command is still recognizable. None outside
    Windows, or when the volume has no short names."""
    if os.name != "nt":
        return None
    import ctypes
    from ctypes import wintypes

    get_short = ctypes.windll.kernel32.GetShortPathNameW
    get_short.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD]
    get_short.restype = wintypes.DWORD
    size = get_short(str(path.parent), None, 0)
    if not size:
        return None
    buffer = ctypes.create_unicode_buffer(size)
    if not get_short(str(path.parent), buffer, size):
        return None
    return f"{Path(buffer.value).as_posix()}/{path.name}"


def shell_path(path: Path, short_folder=_short_folder) -> str:
    """A path written so that both shells Claude Code may use can run it.

    Claude Code runs hooks in Git Bash, or in PowerShell when Git Bash is not installed
    (docs/hooks-notes.md, section 8). A plain path works in both. A quoted one does not:
    PowerShell reads `"C:/x.exe" hook` as a string followed by a stray word, and its fix,
    `& "C:/x.exe" hook`, is an error in bash. So a path is quoted only when nothing else
    works: a path with spaces first gets its short Windows form, which has none.
    """
    text = path.as_posix()
    if not NEEDS_QUOTES.search(text):
        return text
    short = short_folder(path)
    if short and not NEEDS_QUOTES.search(short):
        return short
    return f'"{text}"'


# Correccion - Poll: write the path without quotes when possible, so PowerShell can run it too
def program(which=shutil.which, scripts_dir: str | None = None, python: str | None = None) -> str:
    """How to start zero-token-guard from a hook, written for a shell (see shell_path).

    The short `zero-token-guard` when it is on the PATH. Otherwise the full path of the
    installed script (e.g. inside a virtual environment that is not activated), and as a
    last resort the current Python running the module.
    """
    if which(EXECUTABLE):
        return EXECUTABLE
    folder = Path(scripts_dir or sysconfig.get_path("scripts"))
    for name in (f"{EXECUTABLE}.exe", EXECUTABLE):
        if (folder / name).is_file():
            return shell_path(folder / name)
    return f"{shell_path(Path(python or sys.executable))} -m zero_token_guard"


def hook_command(
    which=shutil.which, scripts_dir: str | None = None, python: str | None = None
) -> str:
    """The command to register: the short `zero-token-guard hook` whenever possible, since
    Claude Code repeats the command twice before every report and each character costs
    tokens."""
    return f"{program(which, scripts_dir, python)} hook"


def is_our_command(command: object) -> bool:
    """True for `zero-token-guard hook`, also with a path or `.exe` before it."""
    if not isinstance(command, str):
        return False
    words = command.replace('"', " ").replace("'", " ").split()
    if len(words) < 2 or words[-1] != "hook":
        return False
    program = words[-2].replace("\\", "/").rsplit("/", 1)[-1].casefold()
    return program in {EXECUTABLE, f"{EXECUTABLE}.exe", "zero_token_guard"}


def hook_entry(command: str) -> dict[str, Any]:
    return {
        "matcher": MATCHER,
        "hooks": [{"type": "command", "command": command, "timeout": HOOK_TIMEOUT}],
    }


def install_check_entry(command: str) -> dict[str, Any]:
    """The entry that checks packages before they are installed."""
    return {
        "matcher": "|".join(SHELLS),
        "hooks": [
            {
                "type": "command",
                "if": f"{shell}({pattern})",
                "command": command,
                "timeout": HOOK_TIMEOUT,
            }
            for shell in SHELLS
            for pattern in INSTALL_FILTERS
        ],
    }


def entries(command: str) -> dict[str, dict[str, Any]]:
    """Everything `install` adds: one entry for each event."""
    stop = {"hooks": [{"type": "command", "command": command, "timeout": HOOK_TIMEOUT}]}
    return {
        HOOK_EVENT: hook_entry(command),
        INSTALL_EVENT: install_check_entry(command),
        **{event: json.loads(json.dumps(stop)) for event in STOP_EVENTS},
    }


# --- reading and writing the settings file ----------------------------------------------------


@dataclass(frozen=True)
class SettingsFile:
    path: Path
    data: dict[str, Any]
    existed: bool
    #: Indentation, line endings and byte order mark of the original file, kept when writing
    #: it back.
    indent: int | str = 2
    final_newline: bool = True
    newline: str = "\n"
    bom: bool = False

    # Correccion - Poll: keep the file's line endings (CRLF on Windows) and byte order mark
    @classmethod
    def read(cls, path: Path) -> SettingsFile:
        if not path.exists():
            return cls(path, {}, existed=False)
        try:
            # Bytes, not read_text: read_text turns CRLF into LF and the ending would be lost.
            content = path.read_bytes()
            raw = content.decode("utf-8-sig")
        except (OSError, UnicodeDecodeError) as error:
            raise SettingsError(f"{path}: cannot be read ({type(error).__name__})") from None
        if not raw.strip():
            return cls(path, {}, existed=True)
        try:
            data = json.loads(raw)
        except ValueError as error:
            raise SettingsError(
                f"{path}: not valid JSON (line {getattr(error, 'lineno', '?')}); "
                "fix it first, it was not changed"
            ) from None
        if not isinstance(data, dict):
            raise SettingsError(f"{path}: expected a JSON object; it was not changed")
        newline = "\r\n" if "\r\n" in raw else "\n"
        bom = content.startswith(codecs.BOM_UTF8)
        return cls(path, data, True, _indent_of(raw), raw.endswith("\n"), newline, bom)

    # Correccion - Poll: write the file back with its original line endings and byte order mark
    def write(self, data: dict[str, Any]) -> Path | None:
        """Write `data` atomically, after backing up the current file. Returns the backup."""
        backup = backup_path(self.path) if self.existed else None
        if backup is not None:
            shutil.copy2(self.path, backup)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        text = json.dumps(data, indent=self.indent, ensure_ascii=False)
        text += "\n" if self.final_newline else ""
        fd, tmp = tempfile.mkstemp(dir=self.path.parent, prefix=".settings-", suffix=".tmp")
        try:
            encoding = "utf-8-sig" if self.bom else "utf-8"
            with os.fdopen(fd, "w", encoding=encoding, newline=self.newline) as stream:
                stream.write(text)
            os.replace(tmp, self.path)
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise
        return backup


# Correccion - Poll: a second change in the same second no longer overwrites the first backup
def backup_path(path: Path) -> Path:
    """`settings.json.<date>-<time>.bak`, with `-2`, `-3`... if that name is already taken.

    Two changes in the same second (install, then uninstall) would otherwise share a name,
    and the second backup would replace the first one, which holds the original file.
    """
    stamp = time.strftime("%Y%m%d-%H%M%S")
    candidate = path.with_name(f"{path.name}.{stamp}.bak")
    number = 2
    while candidate.exists():
        candidate = path.with_name(f"{path.name}.{stamp}-{number}.bak")
        number += 1
    return candidate


def _indent_of(raw: str) -> int | str:
    for line in raw.splitlines()[1:]:
        stripped = line.lstrip(" \t")
        if stripped and len(stripped) < len(line):
            prefix = line[: len(line) - len(stripped)]
            return "\t" if prefix.startswith("\t") else len(prefix)
    return 2


def _hook_groups(data: dict[str, Any], path: Path, event: str) -> list[Any]:
    """The list of groups of `event`, created when it is not there."""
    hooks = data.get("hooks")
    if hooks is None:
        hooks = data["hooks"] = {}
    if not isinstance(hooks, dict):
        raise SettingsError(f'{path}: "hooks" is not an object; it was not changed')
    groups = hooks.get(event)
    if groups is None:
        groups = hooks[event] = []
    if not isinstance(groups, list):
        raise SettingsError(f'{path}: "hooks.{event}" is not a list; it was not changed')
    return groups


def installed_commands(data: dict[str, Any], event: str = HOOK_EVENT) -> list[str]:
    """Our hook commands found in parsed settings, for one event."""
    hooks = data.get("hooks")
    groups = hooks.get(event) if isinstance(hooks, dict) else None
    found = []
    for group in groups if isinstance(groups, list) else []:
        inner = group.get("hooks") if isinstance(group, dict) else None
        for hook in inner if isinstance(inner, list) else []:
            if isinstance(hook, dict) and is_our_command(hook.get("command")):
                found.append(hook["command"])
    return found


def outdated_groups(data: dict[str, Any]) -> list[dict[str, Any]]:
    """The groups with our hook that an earlier version registered, and nobody edited."""
    hooks = data.get("hooks")
    groups = hooks.get(HOOK_EVENT) if isinstance(hooks, dict) else None
    found = []
    for group in groups if isinstance(groups, list) else []:
        if not isinstance(group, dict) or group.get("matcher") not in OLD_MATCHERS:
            continue
        inner = group.get("hooks")
        # A group shared with other hooks stays: they were not meant to run after commands.
        if isinstance(inner, list) and inner:
            if all(isinstance(h, dict) and is_our_command(h.get("command")) for h in inner):
                found.append(group)
    return found


def is_outdated(data: dict[str, Any]) -> bool:
    """True when an earlier version installed the hook and `install` would add something."""
    missing = any(not installed_commands(data, event) for event in entries(HOOK_COMMAND))
    return bool(installed_commands(data)) and (missing or bool(outdated_groups(data)))


def _add_missing(data: dict[str, Any], path: Path, command: str) -> None:
    for event, entry in entries(command).items():
        if not installed_commands(data, event):
            _hook_groups(data, path, event).append(entry)


# --- install ----------------------------------------------------------------------------------


def is_installed(path: Path) -> bool:
    """True if our hook is in the settings file at `path`. An unreadable file counts as no."""
    try:
        return bool(installed_commands(SettingsFile.read(path).data))
    except SettingsError:
        return False


#: Shown when the hook is in both the project and the user settings.
TWICE_NOTE = (
    "note: the hook is also installed in {other}, so it runs twice each time; keep only one of them"
)


# Correccion - Poll: se agregan todas las entradas, y una instalacion anterior se actualiza
def install(path: Path, command: str | None = None, other: Path | None = None) -> Result:
    """Add our hook to the settings file at `path`. Running it twice changes nothing, and what
    an earlier version installed is updated in place.

    `other` is the settings file of the other location (global for a project install and the
    other way round): if the hook is there too, the message says so.
    """
    settings = SettingsFile.read(path)
    data = json.loads(json.dumps(settings.data))  # work on a copy
    notes = []
    if other is not None and other != path and is_installed(other):
        notes.append(TWICE_NOTE.format(other=other))
    installed = installed_commands(data)
    if is_outdated(data):
        for group in outdated_groups(data):
            group["matcher"] = MATCHER
        _add_missing(data, path, installed[0])
        backup = _write(settings, data)
        message = (
            f"updated {path}: the hook now also checks files changed by shell commands, packages "
            "before they are installed, and the changed files once more before Claude finishes"
        )
        message = "\n".join([message, f"backup of the previous file: {backup}", *notes])
        return Result(path, True, backup, installed[0], message)
    if installed:
        message = "\n".join([f"already installed in {path}", *notes])
        return Result(path, changed=False, message=message)
    command = command or hook_command()
    _add_missing(data, path, command)
    backup = _write(settings, data)
    where = "created" if not settings.existed else "updated"
    message = (
        f"{where} {path}: added `{command}`, which runs after edits and shell commands, before "
        "commands that install packages, and when Claude finishes"
    )
    if backup:
        message += f"\nbackup of the previous file: {backup}"
    if command != HOOK_COMMAND:
        folder = sysconfig.get_path("scripts")
        message += "\n" + PATH_NOTE.format(executable=EXECUTABLE, folder=folder)
        if command.startswith('"'):
            message += "\n" + QUOTED_NOTE
    message = "\n".join([message, *notes])
    return Result(path, True, backup, command, message)


def _write(settings: SettingsFile, data: dict[str, Any]) -> Path | None:
    try:
        return settings.write(data)
    except OSError as error:
        raise SettingsError(
            f"{settings.path}: cannot be written ({type(error).__name__})"
        ) from None


# --- uninstall (#26) --------------------------------------------------------------------------

#: Shown by `uninstall` when the other location still has the hook.
OTHER_NOTE = "note: the hook is still installed in {other}"


# Correccion - Poll: se quita de todos los eventos, no solo de PostToolUse
def remove_our_hooks(data: dict[str, Any]) -> int:
    """Remove our hook from parsed settings, in place. Returns how many entries went.

    Only our hook is removed: a group that also holds other hooks keeps them, and a group,
    the list of an event or the `hooks` object is removed only when ours left it empty.
    """
    hooks = data.get("hooks")
    if not isinstance(hooks, dict):
        return 0
    removed = sum(_remove_from(hooks, event) for event in list(hooks))
    if removed and not hooks:
        del data["hooks"]
    return removed


def _remove_from(hooks: dict[str, Any], event: str) -> int:
    groups = hooks[event]
    if not isinstance(groups, list):
        return 0
    removed = 0
    kept_groups = []
    for group in groups:
        inner = group.get("hooks") if isinstance(group, dict) else None
        if not isinstance(inner, list):
            kept_groups.append(group)
            continue
        kept = [h for h in inner if not (isinstance(h, dict) and is_our_command(h.get("command")))]
        removed += len(inner) - len(kept)
        if kept or len(kept) == len(inner):
            group["hooks"] = kept
            kept_groups.append(group)
    if removed:
        if kept_groups:
            hooks[event] = kept_groups
        else:
            del hooks[event]
    return removed


def uninstall(path: Path, other: Path | None = None) -> Result:
    """Remove our hook from the settings file at `path`, keeping everything else.

    A file left empty (`{}`) held nothing but our hook, so it is deleted, together with its
    `.claude` folder when that folder is then empty: the project looks as it did before
    `install` created them. Running it when the hook is not there changes nothing.
    """
    settings = SettingsFile.read(path)
    data = json.loads(json.dumps(settings.data))  # work on a copy
    notes = []
    if other is not None and other != path and is_installed(other):
        notes.append(OTHER_NOTE.format(other=other))
    if not settings.existed or not remove_our_hooks(data):
        message = "\n".join([f"not installed in {path}; nothing changed", *notes])
        return Result(path, changed=False, message=message)
    backup = None
    try:
        if data:
            backup = settings.write(data)
            message = f"removed the hook from {path}"
        else:
            path.unlink()
            if path.parent.name == ".claude" and not any(path.parent.iterdir()):
                path.parent.rmdir()
            message = f"removed the hook: deleted {path}, which held nothing else"
    except OSError as error:
        raise SettingsError(f"{path}: cannot be written ({type(error).__name__})") from None
    if backup:
        message += f"\nbackup of the previous file: {backup}"
    return Result(path, True, backup, message="\n".join([message, *notes]))
