"""Reading the PostToolUse payload sent by Claude Code (issue #6).

Payload shapes follow the real payloads captured in docs/hooks-notes.md.
"""

import io
import json
import subprocess
import sys
from pathlib import Path, PureWindowsPath

import pytest

from zero_token_guard.hook import edited_paths, main, parse_payload


def payload(tool_name, tool_input, **extra):
    data = {
        "session_id": "abc123",
        "cwd": extra.pop("cwd", "/does/not/matter"),
        "permission_mode": "acceptEdits",
        "hook_event_name": "PostToolUse",
        "tool_name": tool_name,
        "tool_input": tool_input,
        "tool_response": {},
        "tool_use_id": "toolu_test",
    }
    data.update(extra)
    return data


def roundtrip(data):
    """Encode like Claude Code does (JSON, UTF-8) and parse it back."""
    return parse_payload(json.dumps(data).encode("utf-8"))


# --- one test per file-editing tool --------------------------------------------------------


def test_write(tmp_path):
    target = tmp_path / "app.py"
    data = roundtrip(payload("Write", {"file_path": str(target), "content": "print('hi')"}))
    assert edited_paths(data) == [target]


def test_edit(tmp_path):
    target = tmp_path / "app.py"
    tool_input = {
        "file_path": str(target),
        "old_string": "a",
        "new_string": "b",
        "replace_all": False,
    }
    assert edited_paths(roundtrip(payload("Edit", tool_input))) == [target]


def test_multiedit_from_older_versions(tmp_path):
    target = tmp_path / "app.py"
    tool_input = {"file_path": str(target), "edits": [{"old_string": "a", "new_string": "b"}]}
    assert edited_paths(roundtrip(payload("MultiEdit", tool_input))) == [target]


def test_notebookedit_uses_notebook_path(tmp_path):
    target = tmp_path / "analysis.ipynb"
    tool_input = {"notebook_path": str(target), "new_source": "x = 1"}
    assert edited_paths(roundtrip(payload("NotebookEdit", tool_input))) == [target]


# --- paths ---------------------------------------------------------------------------------


def test_path_with_spaces_and_non_ascii(tmp_path):
    target = tmp_path / "my project" / "café" / "app.py"
    data = roundtrip(payload("Write", {"file_path": str(target), "content": ""}))
    assert edited_paths(data) == [target]


def test_relative_path_is_resolved_against_payload_cwd(tmp_path):
    data = payload("Write", {"file_path": "src/app.py", "content": ""}, cwd=str(tmp_path))
    assert edited_paths(data) == [tmp_path / "src" / "app.py"]


def test_relative_path_without_cwd_uses_project_dir(tmp_path):
    data = payload("Write", {"file_path": "app.py", "content": ""})
    del data["cwd"]
    assert edited_paths(data, env={"CLAUDE_PROJECT_DIR": str(tmp_path)}) == [tmp_path / "app.py"]


@pytest.mark.skipif(sys.platform != "win32", reason="Windows drive paths only exist on Windows")
def test_windows_backslash_path():
    raw = rb'{"hook_event_name": "PostToolUse", "tool_name": "Edit",'
    raw += rb' "tool_input": {"file_path": "C:\\my project\\src\\index.ts"}}'
    [path] = edited_paths(parse_payload(raw))
    assert PureWindowsPath(path) == PureWindowsPath(r"C:\my project\src\index.ts")
    assert path.is_absolute()


# --- payloads that must be ignored ---------------------------------------------------------


@pytest.mark.parametrize("tool_name", ["Read", "Bash", "Grep", None])
def test_tools_that_do_not_edit_files_are_ignored(tool_name):
    assert edited_paths(payload(tool_name, {"file_path": "/x/app.py"})) == []


def test_other_events_are_ignored():
    data = payload("Write", {"file_path": "/x/app.py"}, hook_event_name="PreToolUse")
    assert edited_paths(data) == []


@pytest.mark.parametrize(
    "tool_input", [None, "app.py", [], {}, {"file_path": ""}, {"file_path": 42}]
)
def test_missing_or_invalid_path_is_ignored(tool_input):
    assert edited_paths(payload("Write", tool_input)) == []


@pytest.mark.parametrize(
    "raw", [b"", b"   ", b"not json", b"[1, 2]", b'"text"', b"\xff\xfe\x00garbage", b"{"]
)
def test_malformed_input_is_not_a_payload(raw):
    assert parse_payload(raw) is None


def test_utf8_bom_is_accepted():
    assert parse_payload(b'\xef\xbb\xbf{"tool_name": "Write"}') == {"tool_name": "Write"}


# --- the `hook` command --------------------------------------------------------------------


@pytest.mark.parametrize("raw", [b"", b"not json", b"\xff\xfe", b'{"tool_name": "Write"}'])
def test_main_exits_0_on_unusable_input(raw):
    assert main(io.BytesIO(raw)) == 0


@pytest.mark.parametrize("raw", [b"", b"{broken", json.dumps(payload("Read", {})).encode()])
def test_hook_command_is_silent_with_exit_0(raw):
    result = subprocess.run(
        [sys.executable, "-m", "zero_token_guard", "hook"],
        input=raw,
        capture_output=True,
        check=False,
    )
    assert (result.returncode, result.stdout, result.stderr) == (0, b"", b"")


def test_hook_command_accepts_a_real_payload(tmp_path):
    target = tmp_path / "app.py"
    target.write_text("print('hi')\n", encoding="utf-8")
    raw = json.dumps(payload("Write", {"file_path": str(target), "content": ""})).encode()
    result = subprocess.run(
        [sys.executable, "-m", "zero_token_guard", "hook"],
        input=raw,
        capture_output=True,
        check=False,
    )
    assert (result.returncode, result.stdout, result.stderr) == (0, b"", b"")
    assert Path(target).read_text(encoding="utf-8") == "print('hi')\n"
