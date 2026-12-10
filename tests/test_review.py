"""The changed files are reviewed before Claude finishes (issue #117)."""

import io
import json
import shutil
import subprocess
import sys
import time
from datetime import UTC, datetime

import pytest

from zero_token_guard.config import Config, load_config
from zero_token_guard.hook import EXIT_FINDINGS, EXIT_OK, main
from zero_token_guard.review import session_start
from zero_token_guard.session import SessionMemory

needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")

VULNERABLE = "import os\nos.system(input())\n"
CLEAN = "def add(a, b):\n    return a + b\n"


@pytest.fixture
def project(tmp_path):
    folder = tmp_path / "project"
    folder.mkdir()
    return folder


@pytest.fixture
def repo(project):
    subprocess.run(["git", "init", "-q"], cwd=project, check=True)
    return project


def transcript(folder, age=60):
    """A transcript whose session started `age` seconds ago, as Claude Code writes it."""
    moment = datetime.fromtimestamp(time.time() - age, UTC)
    stamp = moment.isoformat(timespec="milliseconds").replace("+00:00", "Z")
    path = folder.parent / "transcript.jsonl"
    lines = [{"type": "mode", "mode": "normal"}, {"type": "user", "timestamp": stamp}]
    path.write_text("\n".join(json.dumps(line, separators=(",", ":")) for line in lines))
    return str(path)


def run(project, event="Stop", config=None, **extra):
    data = {"hook_event_name": event, "session_id": "s1", "cwd": str(project)}
    if event in ("Stop", "SubagentStop"):
        data |= {"stop_hook_active": False, "last_assistant_message": "Done."}
    out = io.BytesIO()
    code = main(
        stdin=io.BytesIO(json.dumps(data | extra).encode()),
        stderr=out,
        env={"CLAUDE_PROJECT_DIR": str(project)} | cache_of(),
        config=config,
    )
    return code, out.getvalue().decode("utf-8")


def cache_of():
    import os

    from zero_token_guard.session import CACHE_DIR_ENV

    return {CACHE_DIR_ENV: os.environ[CACHE_DIR_ENV]}


def edit(project, name, text, **extra):
    """Claude writes a file, and the hook runs after it."""
    path = project / name
    path.write_text(text, encoding="utf-8")
    tool_input = {"file_path": str(path), "content": text}
    return run(project, "PostToolUse", tool_name="Write", tool_input=tool_input, **extra)


# --- what is reported -------------------------------------------------------------------------


def test_a_problem_that_was_ignored_is_reported_once_more(project):
    assert edit(project, "app.py", VULNERABLE)[0] == EXIT_FINDINGS
    code, message = run(project)
    assert code == EXIT_FINDINGS
    assert "app.py:2  ZTG-PY-003" in message and "tell the user why they stay" in message
    assert run(project) == (EXIT_OK, "")  # never twice for the same finding


def test_it_is_reported_even_after_the_repeat_limit(project):
    for _ in range(4):
        edit(project, "app.py", VULNERABLE)
    assert edit(project, "app.py", VULNERABLE) == (EXIT_OK, "")
    assert run(project)[0] == EXIT_FINDINGS


@needs_git
def test_a_file_written_by_a_command_nobody_saw(repo):
    """A command that failed or ran in the background: the hook did not run after it."""
    (repo / "app.py").write_text(VULNERABLE, encoding="utf-8")
    code, message = run(repo, transcript_path=transcript(repo))
    assert code == EXIT_FINDINGS and "app.py:2" in message


def test_a_session_without_problems_is_silent(project):
    assert run(project) == (EXIT_OK, "")
    assert edit(project, "app.py", CLEAN) == (EXIT_OK, "")
    assert run(project) == (EXIT_OK, "")


def test_a_problem_that_was_fixed_is_silent(project):
    edit(project, "app.py", VULNERABLE)
    edit(project, "app.py", CLEAN)
    assert run(project) == (EXIT_OK, "")
    edit(project, "gone.py", VULNERABLE)
    (project / "gone.py").unlink()
    assert run(project) == (EXIT_OK, "")


@needs_git
def test_files_from_before_the_session_are_not_claude_s(repo):
    (repo / "mine.py").write_text(VULNERABLE, encoding="utf-8")
    assert run(repo, transcript_path=transcript(repo, age=-60)) == (EXIT_OK, "")
    assert run(repo) == (EXIT_OK, "")  # no transcript and nothing seen: no way to know


@needs_git
def test_without_a_transcript_the_first_change_marks_the_start(repo):
    edit(repo, "util.py", CLEAN)
    (repo / "app.py").write_text(VULNERABLE, encoding="utf-8")
    assert run(repo, transcript_path=str(repo / "missing.jsonl"))[0] == EXIT_FINDINGS


@needs_git
def test_one_file_is_reported_once(repo):
    """Both the hook's memory and git know the file."""
    edit(repo, "app.py", VULNERABLE)
    message = run(repo, transcript_path=transcript(repo))[1]
    assert message.startswith("zero-token-guard found 1 problem:")


# --- the user can always finish ---------------------------------------------------------------


def test_a_turn_that_already_continued_always_ends(project):
    edit(project, "app.py", VULNERABLE)
    assert run(project, stop_hook_active=True) == (EXIT_OK, "")


def test_it_can_be_turned_off(project):
    off = Config(review_at_end=False)
    edit(project, "app.py", VULNERABLE, config=off)
    assert run(project, config=off) == (EXIT_OK, "")
    edit(project, "app.py", VULNERABLE)
    (project / ".zero-token-guard.toml").write_text("review_at_end = false\n", encoding="utf-8")
    assert run(project) == (EXIT_OK, "")


def test_a_wrong_setting_keeps_the_review(project):
    (project / ".zero-token-guard.toml").write_text("review_at_end = 'no'\n", encoding="utf-8")
    config = load_config(project, {})
    assert config.review_at_end and "review_at_end must be true or false" in config.problems


def test_an_internal_error_never_keeps_the_session(project, monkeypatch):
    from zero_token_guard import runner

    edit(project, "app.py", VULNERABLE)
    monkeypatch.setattr(runner, "scan_files", lambda *_: 1 / 0)
    code, message = run(project)
    assert code == EXIT_OK and "internal error" in message


# --- subagents --------------------------------------------------------------------------------


@needs_git
def test_a_subagent_answers_only_for_its_files(repo):
    edit(repo, "mine.py", VULNERABLE)
    edit(repo, "its.py", VULNERABLE, agent_id="a1", agent_type="general-purpose")
    assert run(repo, "SubagentStop", agent_id="a2") == (EXIT_OK, "")
    assert run(repo, "SubagentStop") == (EXIT_OK, "")
    code, message = run(repo, "SubagentStop", agent_id="a1")
    assert code == EXIT_FINDINGS and "its.py" in message and "mine.py" not in message
    # Then the main one reports the rest, not the same again.
    message = run(repo, transcript_path=transcript(repo))[1]
    assert "mine.py" in message and "its.py" not in message


# --- the memory and the start of the session --------------------------------------------------


def test_the_memory_keeps_the_files(tmp_path):
    path = tmp_path / "s.json"
    memory = SessionMemory(path)
    outside = tmp_path.parent / "other.py"
    memory.record([tmp_path / "a.py", outside], tmp_path, None, 100.0)
    memory.record([tmp_path / "src" / "b.py"], tmp_path, "a1", 200.0)
    memory.save()
    again = SessionMemory(path)
    assert again.started == 100.0 and not again.changed
    assert again.files == {"a.py": "", "src/b.py": "a1"}
    assert again.files_of(tmp_path) == [tmp_path / "a.py", tmp_path / "src" / "b.py"]
    assert again.files_of(tmp_path, "a1") == [tmp_path / "src" / "b.py"]
    again.record([tmp_path / "a.py"], tmp_path, None, 300.0)
    assert not again.changed  # nothing new to write


@pytest.mark.parametrize("text", ['{"counts": {}, "files": []}', '{"files": 3}', "[]", "x"])
def test_a_broken_memory_starts_again(tmp_path, text):
    path = tmp_path / "s.json"
    path.write_text(text, encoding="utf-8")
    memory = SessionMemory(path)
    assert memory.files == {} and memory.counts == {}


def test_session_start(tmp_path):
    path = tmp_path / "t.jsonl"
    path.write_text('{"a":1}\n{"timestamp":"2026-12-09T10:00:00.500Z"}\n{"timestamp":"x"}')
    assert session_start(str(path)) == datetime(2026, 12, 9, 10, 0, 0, 500_000, UTC).timestamp()
    path.write_text('{"timestamp":"99:99"}')
    assert session_start(str(path)) is None
    for value in (None, "", 3, str(tmp_path / "missing")):
        assert session_start(value) is None


def test_the_detectors_are_not_loaded_when_nothing_changed(project):
    code = (
        "import io, json, sys\n"
        "from zero_token_guard.hook import main\n"
        "data = json.dumps({'hook_event_name': 'Stop', 'session_id': 'none'}).encode()\n"
        "assert main(stdin=io.BytesIO(data)) == 0\n"
        "print('zero_token_guard.detectors' in sys.modules)\n"
    )
    done = subprocess.run([sys.executable, "-c", code], cwd=project, capture_output=True, text=True)
    assert done.stdout.strip() == "False", done.stderr
