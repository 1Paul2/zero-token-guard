"""The automated end-to-end checklist (issue #35): everything except the Claude Code sessions,
which need an account and run by hand or in the End-to-end check workflow."""

import importlib.util
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "e2e_check.py"


@pytest.fixture(scope="module")
def e2e():
    spec = importlib.util.spec_from_file_location("e2e_check", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_hook_statuses_come_from_the_debug_log(e2e, tmp_path):
    log = tmp_path / "debug.log"
    log.write_text(
        "[DEBUG] Hooks: PostToolUse:Write [zero-token-guard hook] finished with status 2 (260ms)\n"
        "[DEBUG] Hooks: PostToolUse:Write [other hook] finished with status 1 (5ms)\n"
        "[DEBUG] Hooks: PostToolUse:Edit [zero-token-guard hook] finished with status 0 (251ms)\n"
        "[DEBUG] Hooks: Stop [zero-token-guard hook] finished with status 0 (120ms)\n"
    )
    assert e2e.hook_statuses(log) == [2, 0, 0]
    assert e2e.hook_statuses(log, "Stop") == [0]
    assert e2e.hook_statuses(tmp_path / "missing.log") == []


def test_checklist_passes_only_when_every_check_does(e2e, capsys):
    checks = e2e.Checklist()
    assert checks.check("one", True)
    assert checks.passed
    assert not checks.check("two", False, "statuses []")
    assert not checks.passed
    assert capsys.readouterr().out == "PASS  one\nFAIL  two  (statuses [])\n"


def test_a_working_session_returns_the_answer(e2e):
    stdout = '{"type": "result", "subtype": "success", "is_error": false, "result": "NONE"}'
    assert e2e.read_answer(0, stdout, "") == ("NONE", "")


def test_the_answer_comes_from_the_last_line_of_stream_json(e2e):
    stdout = (
        '{"type": "system", "subtype": "init"}\n'
        '{"type": "user", "message": "db.py:2  ZTG-PY-001 SQL injection (CWE-89)"}\n'
        "not json\n"
        '{"type": "result", "subtype": "success", "is_error": false, "result": "Fixed it."}\n'
    )
    assert e2e.read_answer(0, stdout, "") == ("Fixed it.", "")
    # The stream stopped before its result: the session failed.
    assert e2e.read_answer(1, '{"type": "system"}\n', "Error: boom") == ("", "exit 1: Error: boom")


def test_a_failed_session_says_why(e2e):
    # An API error still comes as JSON, with is_error and the message in result.
    # The subtype is "success" even then, so the exit code is shown instead.
    stdout = '{"subtype": "success", "is_error": true, "result": "Credit balance is too low"}'
    assert e2e.read_answer(1, stdout, "") == (
        "Credit balance is too low",
        "exit 1: Credit balance is too low",
    )
    stdout = '{"subtype": "error_max_turns", "is_error": true, "result": ""}'
    assert e2e.read_answer(1, stdout, "")[1] == "error_max_turns"
    # No JSON at all: the last line of stderr.
    assert e2e.read_answer(1, "", "starting\nError: not logged in\n") == (
        "",
        "exit 1: Error: not logged in",
    )
    assert e2e.read_answer(1, "", "") == ("", "exit 1: no output")
    assert len(e2e.read_answer(1, "", "x" * 500)[1]) == 200


def test_a_refused_tool_counts_as_a_failed_session(e2e):
    stdout = (
        '{"subtype": "success", "is_error": false, "result": "I could not write it.",'
        ' "permission_denials": [{"tool_name": "Write",'
        ' "tool_input": {"file_path": "C:\\\\tmp\\\\db.py"}}]}'
    )
    assert e2e.read_answer(0, stdout, "") == (
        "I could not write it.",
        "permission denied: Write C:\\tmp\\db.py",
    )
    stdout = '{"is_error": false, "result": "NONE", "permission_denials": []}'
    assert e2e.read_answer(0, stdout, "") == ("NONE", "")


def test_the_hook_finds_this_python_s_programs(e2e):
    import sysconfig

    folders = e2e.child_env()["PATH"].split(e2e.os.pathsep)
    assert folders[0] == sysconfig.get_path("scripts")


def test_install_and_uninstall_steps_without_claude(e2e, tmp_path):
    env = e2e.child_env()
    e2e.tool("install", cwd=tmp_path, env=env)
    assert (tmp_path / ".claude" / "settings.json").exists()
    e2e.tool("uninstall", cwd=tmp_path, env=env)
    assert not (tmp_path / ".claude" / "settings.json").exists()
