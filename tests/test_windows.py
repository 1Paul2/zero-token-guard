"""Windows support (issue #30): the hook run through real shells, as Claude Code runs it.

Claude Code runs hooks in Git Bash, or in PowerShell when Git Bash is not installed
(docs/hooks-notes.md, section 8). These tests start the registered command in those shells,
with what Windows users really have: backslash paths, spaces and accents in folder names, and
files saved with a byte order mark and CRLF line endings. The manual checks that cannot run in
CI are in docs/windows-checklist.md.
"""

import codecs
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from zero_token_guard.install import hook_command
from zero_token_guard.session import CACHE_DIR_ENV

windows_only = pytest.mark.skipif(sys.platform != "win32", reason="PowerShell 5.1 is Windows")


def git_bash() -> str | None:
    """Git Bash on Windows (not the WSL `bash.exe` that may come first on the PATH), or the
    system bash elsewhere."""
    if sys.platform != "win32":
        return shutil.which("bash")
    git = shutil.which("git")
    if git is None:
        return None
    # git.exe is in Git\cmd, Git\bin or Git\mingw64\bin; bash.exe is in Git\bin.
    for folder in list(Path(git).parents)[:3]:
        if (folder / "bin" / "bash.exe").is_file():
            return str(folder / "bin" / "bash.exe")
    return None


@pytest.fixture
def edited_file(tmp_path):
    """What Claude just wrote, in a project whose path has a space and accents."""
    project = tmp_path / "Mi Proyecto ñandú"
    path = project / "módulo" / "café.py"
    path.parent.mkdir(parents=True)
    path.write_bytes(codecs.BOM_UTF8 + b"x = 1\r\neval(user_input)\r\n")
    return project, path


def payload(path: Path) -> bytes:
    data = {
        "session_id": "windows-test",
        "hook_event_name": "PostToolUse",
        "tool_name": "Write",
        "tool_input": {"file_path": str(path)},  # backslashes on Windows, as Claude Code sends
    }
    return json.dumps(data, ensure_ascii=False).encode("utf-8")


def command() -> str:
    """The command `install` registers when zero-token-guard is not on the PATH: the current
    Python with `-m`, written for both shells (see install.shell_path)."""
    return hook_command(which=lambda name: None, scripts_dir=os.devnull, python=sys.executable)


def run(argv, project, path):
    env = {**os.environ, "CLAUDE_PROJECT_DIR": str(project)}
    env[CACHE_DIR_ENV] = os.environ[CACHE_DIR_ENV]
    done = subprocess.run(argv, input=payload(path), env=env, capture_output=True, timeout=120)
    return done.returncode, done.stderr.decode("utf-8", "replace")


EXPECTED = "módulo/café.py:2  ZTG-PY-002"


@pytest.mark.skipif(git_bash() is None, reason="Git Bash is not installed")
def test_hook_in_git_bash(edited_file):
    project, path = edited_file
    code, message = run([git_bash(), "-c", command()], project, path)
    assert code == 2, message
    assert EXPECTED in message


@windows_only
def test_hook_in_powershell(edited_file, tmp_path):
    project, path = edited_file
    # The command text parsed by PowerShell itself, as a script, so that no quotes are
    # removed on the way in.
    script = tmp_path / "hook.ps1"
    script.write_text(command() + "\n", encoding="utf-8-sig")
    argv = ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass"]
    code, message = run([*argv, "-File", str(script)], project, path)
    assert EXPECTED in message, message


@windows_only
def test_a_quoted_path_is_a_syntax_error_in_powershell(tmp_path):
    """Why install never quotes a path unless it has to (install.shell_path)."""
    exe = Path(sys.executable).as_posix()
    script = tmp_path / "quoted.ps1"
    script.write_text(f'"{exe}" --version\n', encoding="utf-8-sig")
    argv = ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass"]
    done = subprocess.run([*argv, "-File", str(script)], capture_output=True, timeout=120)
    assert b"Python" not in done.stdout  # Python never started
