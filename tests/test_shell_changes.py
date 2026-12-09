"""Files changed by shell commands are scanned too (issue #115)."""

import io
import json
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

from zero_token_guard import shell_changes
from zero_token_guard.hook import EXIT_FINDINGS, EXIT_OK, edited_paths, main
from zero_token_guard.shell_changes import MAX_FILES, changed_files, only_reads

needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")

VULNERABLE = "import os\nos.system(input())\n"
CLEAN = "def add(a, b):\n    return a + b\n"


def payload(command="python make.py", tool="Bash", **extra):
    """What Claude Code 2.1.339 sends after a command (docs/hooks-notes.md, section 10)."""
    response = {"stdout": "", "stderr": "", "interrupted": False, "isImage": False}
    return {
        "hook_event_name": "PostToolUse",
        "tool_name": tool,
        "tool_input": {"command": command, "description": "test"},
        "tool_response": response | extra.pop("response", {}),
        "duration_ms": 100,
        **extra,
    }


def git(folder, *args):
    command = ["git", "-c", "user.name=t", "-c", "user.email=t@example.com", *args]
    subprocess.run(command, cwd=folder, check=True, capture_output=True)


def put(folder, name, text=VULNERABLE):
    path = folder / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


@pytest.fixture
def repo(tmp_path):
    folder = tmp_path / "repo"
    folder.mkdir()
    git(folder, "init", "-q")
    return folder


def run_hook(folder, data, **kwargs):
    stderr = io.BytesIO()
    code = main(
        stdin=io.BytesIO(json.dumps(data).encode()),
        stderr=stderr,
        env={"CLAUDE_PROJECT_DIR": str(folder)},
        **kwargs,
    )
    return code, stderr.getvalue().decode("utf-8")


# --- the whole hook -------------------------------------------------------------------------


@needs_git
@pytest.mark.parametrize("tool", ["Bash", "PowerShell"])
def test_a_file_written_by_a_command_is_reported(repo, tool):
    put(repo, "app.py")
    code, message = run_hook(repo, payload("cat > app.py << 'EOF'", tool))
    assert code == EXIT_FINDINGS
    assert "app.py:2" in message and "ZTG-PY-003" in message


def test_it_also_works_without_git(tmp_path):
    put(tmp_path, "src/app.py")
    code, message = run_hook(tmp_path, payload("cp template src/app.py"))
    assert code == EXIT_FINDINGS and "src/app.py:2" in message


@needs_git
def test_clean_files_and_commands_that_change_nothing_are_silent(repo):
    assert run_hook(repo, payload("npm test")) == (EXIT_OK, "")
    put(repo, "app.py", CLEAN)
    assert run_hook(repo, payload("python make.py")) == (EXIT_OK, "")


@needs_git
def test_excluded_folders_stay_excluded(repo):
    put(repo, "node_modules/lib/index.py")
    assert run_hook(repo, payload("npm install lib")) == (EXIT_OK, "")


@needs_git
def test_only_the_most_recent_files_are_scanned(repo, monkeypatch):
    for number in range(MAX_FILES + 5):
        put(repo, f"f{number}.py", CLEAN)
    scanned = []

    def scan_files(files, *_args):
        scanned.extend(files)
        return real(files, *_args)

    from zero_token_guard import runner

    real = runner.scan_files
    monkeypatch.setattr(runner, "scan_files", scan_files)
    assert run_hook(repo, payload("black ."))[0] == EXIT_OK
    assert len(scanned) == MAX_FILES


def test_the_detectors_are_not_loaded_when_nothing_changed():
    code = (
        "import io, json, sys\n"
        "from zero_token_guard.hook import main\n"
        "data = json.dumps({'tool_name': 'Bash', 'tool_input': {'command': 'ls'}}).encode()\n"
        "assert main(stdin=io.BytesIO(data)) == 0\n"
        "print('zero_token_guard.detectors' in sys.modules)\n"
    )
    done = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True)
    assert done.stdout.strip() == "False", done.stderr


# --- which files changed ----------------------------------------------------------------------


@needs_git
def test_modified_new_and_deleted_files(repo):
    for name in ("changed.py", "same.py", "deleted.py"):
        put(repo, name, CLEAN)
    git(repo, "add", ".")
    git(repo, "commit", "-qm", "first")
    put(repo, "changed.py")
    put(repo, "new folder/ñandú.py")
    (repo / "deleted.py").unlink()
    found = {path.relative_to(repo).as_posix() for path in changed_files(payload(), repo)}
    assert found == {"changed.py", "new folder/ñandú.py"}


@needs_git
def test_files_from_before_the_command_are_not_its_own(repo):
    put(repo, "old.py")
    later = time.time() + 3600
    assert changed_files(payload(), repo, now=later) == []
    # A command that lasted more than an hour did write it.
    assert len(changed_files(payload(duration_ms=3_700_000), repo, now=later)) == 1


@pytest.mark.parametrize("duration", [None, "100", True, -5])
def test_a_command_without_a_duration(tmp_path, duration):
    put(tmp_path, "app.py")
    data = payload(duration_ms=duration)
    assert len(changed_files(data, tmp_path, now=time.time() + 5)) == 1
    assert changed_files(data, tmp_path, now=time.time() + 60) == []


@needs_git
def test_a_command_run_in_a_subfolder(repo):
    put(repo, "app.py")
    folder = repo / "docs"
    folder.mkdir()
    assert edited_paths(payload(cwd=str(folder))) == [repo / "app.py"]


@needs_git
def test_files_ignored_by_git_are_left_out(repo):
    put(repo, ".gitignore", "out/\n")
    put(repo, "out/app.py")
    assert [path.name for path in changed_files(payload(), repo)] == [".gitignore"]


@needs_git
def test_a_repository_inside_another_is_not_a_file(repo):
    inner = repo / "inner"
    inner.mkdir()
    git(inner, "init", "-q")
    put(inner, "app.py")
    assert changed_files(payload(), repo) == []


def test_git_that_fails_or_is_missing_finds_nothing(tmp_path, monkeypatch):
    (tmp_path / ".git").mkdir()
    put(tmp_path, "app.py")
    for error in (FileNotFoundError("git"), subprocess.TimeoutExpired("git", 2)):

        def run(*_args, error=error, **_kwargs):
            raise error

        monkeypatch.setattr(shell_changes.subprocess, "run", run)
        assert changed_files(payload(), tmp_path) == []


def test_the_walk_without_git_has_limits(tmp_path, monkeypatch):
    for folder in "abcd":
        for number in range(5):
            put(tmp_path, f"{folder}/{number}.py")
    put(tmp_path, "node_modules/lib.py")
    assert len(changed_files(payload(), tmp_path)) == 20
    monkeypatch.setattr(shell_changes, "MAX_ENTRIES", 8)
    assert 0 < len(changed_files(payload(), tmp_path)) < 20
    assert changed_files(payload(), tmp_path / "missing") == []


# --- the list of Claude Code (bashEditDiff) ---------------------------------------------------


def test_the_list_of_claude_code_is_used_when_it_is_there(tmp_path):
    listed = put(tmp_path, "listed.py")
    put(tmp_path, "other.py")
    diff = {"changedFiles": [str(listed), "other-gone.py", 5], "files": []}
    later = time.time() + 3600  # no dates needed: Claude Code knows which files they are
    data = payload(response={"bashEditDiff": diff})
    assert changed_files(data, tmp_path, now=later) == [listed]


def test_skipped_and_unavailable_lists(tmp_path):
    written = put(tmp_path, "app.py")
    skipped = payload(response={"bashEditDiff": {"skipped": True, "changedFiles": []}})
    assert changed_files(skipped, tmp_path) == []
    for diff in ({"unavailable": True, "changedFiles": []}, {"changedFiles": "x"}, "x", None):
        data = payload(response={"bashEditDiff": diff})
        assert changed_files(data, tmp_path) == [written]


# --- commands that only read --------------------------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "ls -la",
        "git status && git diff HEAD~1",
        "cat app.py | grep -n import | head -5",
        "cd src; pwd\nls",
        "Get-ChildItem src",
    ],
)
def test_commands_that_only_read(command):
    assert only_reads(command)


@pytest.mark.parametrize(
    "command",
    [
        "cat > app.py << 'EOF'\nx = 1\nEOF",
        "echo hi >> a.txt",
        "cat a.txt | tee b.txt",
        "sed -i s/a/b/ app.py",
        "python make.py",
        "ls && python make.py",
        "echo $(python make.py)",
        "echo `python make.py`",
        "ls & python make.py",
        "git checkout main",
        "git diff --output=a.py",
        "FOO=1 make",
        "",
        "   ",
        None,
        ["ls"],
    ],
)
def test_commands_that_may_change_files(command):
    assert not only_reads(command)


def test_a_command_that_only_reads_never_starts_git(tmp_path, monkeypatch):
    monkeypatch.setattr(shell_changes, "_git_root", lambda folder: pytest.fail("not needed"))
    put(tmp_path, "app.py")
    assert changed_files(payload("ls"), tmp_path) == []


def test_strange_payloads_never_fail(tmp_path):
    put(tmp_path, "app.py")
    for data in (
        {"tool_name": "Bash"},
        {"tool_name": "Bash", "tool_input": "x", "tool_response": "x"},
        {"tool_name": "Bash", "tool_input": {"command": 3}, "tool_response": []},
    ):
        assert [path.name for path in changed_files(data, Path(tmp_path))] == ["app.py"]
