"""The pre-commit check (issue #28), in real temporary repositories."""

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from fakes import AWS_ID
from zero_token_guard import cli
from zero_token_guard.git_hook import (
    HOOK_NAME,
    MARKER,
    PREVIOUS_NAME,
    install_git_hook,
    script,
    uninstall_git_hook,
)
from zero_token_guard.install import SettingsError

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")

#: The hook must run this test's own Python and package, whatever is on the PATH.
START = f'"{Path(sys.executable).as_posix()}" -m zero_token_guard'


def git(root, *args, check=True):
    return subprocess.run(
        ["git", *args], cwd=root, capture_output=True, text=True, check=check, timeout=120
    )


@pytest.fixture
def repo(tmp_path):
    root = tmp_path / "my repo"  # a space in the path, as on many Windows machines
    root.mkdir()
    git(root, "init", "-q")
    git(root, "config", "user.name", "Test")
    git(root, "config", "user.email", "test@example.com")
    git(root, "config", "commit.gpgsign", "false")
    return root


def commit(repo, name, text):
    (repo / name).write_text(text, encoding="utf-8")
    git(repo, "add", name)
    return git(repo, "commit", "-q", "-m", f"add {name}", check=False)


def hooks(repo):
    return repo / ".git" / "hooks"


# --- what the issue requires ----------------------------------------------------------------


def test_a_fake_key_is_blocked_and_a_clean_commit_passes(repo):
    install_git_hook(repo, START)
    blocked = commit(repo, "config.py", f'AWS_KEY = "{AWS_ID}"\n')
    assert blocked.returncode != 0
    assert "ZTG-SEC-001" in blocked.stdout + blocked.stderr
    assert AWS_ID not in blocked.stdout + blocked.stderr  # masked, never printed in full
    assert git(repo, "log", "--oneline", check=False).returncode != 0  # nothing committed

    git(repo, "rm", "-q", "--cached", "config.py")
    clean = commit(repo, "app.py", "print('hello')\n")
    assert clean.returncode == 0, clean.stderr
    assert "no problems found" in clean.stdout + clean.stderr


def test_no_verify_skips_the_check(repo):
    install_git_hook(repo, START)
    (repo / "config.py").write_text(f'AWS_KEY = "{AWS_ID}"\n', encoding="utf-8")
    git(repo, "add", "config.py")
    assert git(repo, "commit", "-q", "--no-verify", "-m", "skip", check=False).returncode == 0


def test_a_missing_program_never_blocks_the_commit(repo):
    install_git_hook(repo, '"/no/such/folder/zero-token-guard"')
    result = commit(repo, "config.py", f'AWS_KEY = "{AWS_ID}"\n')
    assert result.returncode == 0
    assert "did not run" in result.stderr


# --- an existing hook is kept and chained ---------------------------------------------------


def write_hook(path, body):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as stream:
        stream.write(body)
    path.chmod(0o755)


def test_an_existing_hook_runs_first_and_comes_back(repo):
    existing = hooks(repo) / HOOK_NAME
    body = '#!/bin/sh\necho "lint ran" >&2\n'
    write_hook(existing, body)
    result = install_git_hook(repo, START)
    assert "renamed " + PREVIOUS_NAME in result.message
    assert (hooks(repo) / PREVIOUS_NAME).read_text(encoding="utf-8") == body

    outcome = commit(repo, "app.py", "x = 1\n")
    assert outcome.returncode == 0 and "lint ran" in outcome.stderr

    uninstall_git_hook(repo)
    assert existing.read_text(encoding="utf-8") == body
    assert not (hooks(repo) / PREVIOUS_NAME).exists()


def test_a_failing_existing_hook_still_stops_the_commit(repo):
    write_hook(hooks(repo) / HOOK_NAME, '#!/bin/sh\necho "lint failed" >&2\nexit 3\n')
    install_git_hook(repo, START)
    outcome = commit(repo, "app.py", "x = 1\n")
    assert outcome.returncode != 0 and "lint failed" in outcome.stderr


def test_two_leftover_hooks_are_not_touched(repo):
    write_hook(hooks(repo) / HOOK_NAME, "#!/bin/sh\n")
    write_hook(hooks(repo) / PREVIOUS_NAME, "#!/bin/sh\n")
    with pytest.raises(SettingsError, match="nothing was changed"):
        install_git_hook(repo, START)
    assert (hooks(repo) / HOOK_NAME).read_text(encoding="utf-8") == "#!/bin/sh\n"


# --- install and uninstall ------------------------------------------------------------------


def test_installing_twice_changes_nothing(repo):
    assert install_git_hook(repo, START).changed
    before = (hooks(repo) / HOOK_NAME).read_bytes()
    second = install_git_hook(repo, START)
    assert not second.changed and "already" in second.message
    assert (hooks(repo) / HOOK_NAME).read_bytes() == before
    assert not (hooks(repo) / PREVIOUS_NAME).exists()


def test_uninstall_removes_only_our_hook(repo):
    assert not uninstall_git_hook(repo).changed
    write_hook(hooks(repo) / HOOK_NAME, "#!/bin/sh\n")
    result = uninstall_git_hook(repo)
    assert not result.changed and "nothing changed" in result.message
    assert (hooks(repo) / HOOK_NAME).exists()


def test_the_script_uses_lf_line_endings(repo):
    install_git_hook(repo, START)
    content = (hooks(repo) / HOOK_NAME).read_bytes()
    assert b"\r\n" not in content and content.startswith(b"#!/bin/sh\n")
    assert MARKER.encode() in content


def test_core_hooks_path_is_followed(repo):
    git(repo, "config", "core.hooksPath", ".githooks")
    result = install_git_hook(repo, START)
    assert result.path == repo / ".githooks" / HOOK_NAME and result.path.exists()


def test_from_a_subfolder(repo):
    (repo / "src").mkdir()
    assert (
        install_git_hook(repo / "src", START).path.resolve() == (hooks(repo) / HOOK_NAME).resolve()
    )


def test_outside_a_repository(tmp_path):
    with pytest.raises(SettingsError, match="not a git repository"):
        install_git_hook(tmp_path, START)


@pytest.mark.parametrize(
    ("start", "launcher"),
    [
        ("zero-token-guard", "zero-token-guard"),
        ('"C:/My Tools/zero-token-guard.exe"', '"C:/My Tools/zero-token-guard.exe"'),
        ('"C:/Py 3/python.exe" -m zero_token_guard', '"C:/Py 3/python.exe"'),
    ],
)
def test_the_script_checks_the_right_program(start, launcher):
    text = script(start)
    assert f"command -v {launcher} >/dev/null" in text
    assert f"\n{start} scan --staged\n" in text


def test_cli(repo, monkeypatch, capsys):
    monkeypatch.chdir(repo)
    assert cli.main(["install", "--git-hook"]) == 0
    assert "installed the pre-commit check" in capsys.readouterr().out
    assert cli.main(["uninstall", "--git-hook"]) == 0
    assert "removed the pre-commit check" in capsys.readouterr().out
    assert not (hooks(repo) / HOOK_NAME).exists()


def test_cli_outside_a_repository(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    assert cli.main(["install", "--git-hook"]) == 1
    assert "not a git repository" in capsys.readouterr().err
