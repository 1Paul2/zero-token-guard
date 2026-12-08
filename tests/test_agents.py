"""Adapters for Codex and Gemini CLI (issue #49): the hook finds the files they edited and
reports problems the same way as for Claude Code."""

import io
import json

import pytest

from zero_token_guard.agents import adapted_paths, patch_paths
from zero_token_guard.hook import EXIT_FINDINGS, EXIT_OK, edited_paths, main

VULNERABLE = "def find(cur, name):\n    cur.execute(f\"SELECT * FROM u WHERE n = '{name}'\")\n"
CLEAN = "def add(a, b):\n    return a + b\n"

PATCH = """*** Begin Patch
*** Add File: app/db.py
+def find(cur, name):
+    pass
*** Update File: app/views.py
@@ def index():
-    return 1
+    return 2
*** Update File: old/name.py
*** Move to: new/name.py
@@
-a
+b
*** Delete File: app/unused.py
*** End Patch
"""


# --- reading the payloads -------------------------------------------------------------------


def test_codex_patch_paths():
    assert patch_paths(PATCH) == ["app/db.py", "app/views.py", "old/name.py", "new/name.py"]
    assert patch_paths(["apply_patch", PATCH]) == patch_paths(PATCH)  # as command arguments
    assert patch_paths("*** Begin Patch\r\n*** Add File: a.py\r\n+x\r\n*** End Patch\r\n") == [
        "a.py"
    ]
    assert patch_paths(None) == [] and patch_paths("no patch here") == []


def test_a_file_named_twice_is_scanned_once():
    patch = "*** Update File: a.py\n@@\n-x\n+y\n*** Update File: a.py\n@@\n-y\n+z\n"
    assert patch_paths(patch) == ["a.py"]


def test_codex_payload(tmp_path):
    payload = {
        "hook_event_name": "PostToolUse",
        "tool_name": "apply_patch",
        "cwd": str(tmp_path),
        "tool_input": {"command": PATCH},
    }
    assert adapted_paths(payload)[0] == "app/db.py"
    assert edited_paths(payload)[0] == tmp_path / "app" / "db.py"


def test_gemini_payload(tmp_path):
    for tool in ("write_file", "replace"):
        payload = {
            "hook_event_name": "AfterTool",
            "tool_name": tool,
            "cwd": str(tmp_path),
            "tool_input": {"file_path": "src/app.py", "content": "x"},
        }
        assert edited_paths(payload) == [tmp_path / "src" / "app.py"]


@pytest.mark.parametrize(
    "payload",
    [
        {"hook_event_name": "PreToolUse", "tool_name": "apply_patch", "tool_input": {}},
        {"hook_event_name": "PostToolUse", "tool_name": "Bash", "tool_input": {"command": PATCH}},
        {"hook_event_name": "BeforeTool", "tool_name": "write_file", "tool_input": {}},
        {"hook_event_name": "AfterTool", "tool_name": "read_file", "tool_input": {}},
        {"hook_event_name": "AfterTool", "tool_name": "write_file", "tool_input": "x"},
        {"hook_event_name": "AfterTool", "tool_name": "replace", "tool_input": {"file_path": " "}},
    ],
)
def test_other_events_and_tools_edit_nothing(payload):
    assert edited_paths(payload) == []


def test_claude_code_payloads_are_not_adapted():
    payload = {"tool_name": "Write", "tool_input": {"file_path": "a.py"}}
    assert adapted_paths(payload) is None


# --- through the hook -----------------------------------------------------------------------


def run(payload, root):
    stderr = io.BytesIO()
    code = main(
        stdin=io.BytesIO(json.dumps(payload).encode()),
        stderr=stderr,
        env={"CLAUDE_PROJECT_DIR": str(root)},
    )
    return code, stderr.getvalue().decode()


def test_codex_edit_with_a_problem_is_reported(tmp_path):
    (tmp_path / "db.py").write_text(VULNERABLE, encoding="utf-8")
    (tmp_path / "util.py").write_text(CLEAN, encoding="utf-8")
    patch = "*** Begin Patch\n*** Add File: db.py\n+...\n*** Update File: util.py\n*** End Patch"
    payload = {
        "hook_event_name": "PostToolUse",
        "tool_name": "apply_patch",
        "cwd": str(tmp_path),
        "tool_input": {"command": patch},
    }
    code, message = run(payload, tmp_path)
    assert code == EXIT_FINDINGS
    assert "db.py:2  ZTG-PY-001 SQL injection" in message and "util.py" not in message


def test_gemini_edit_with_a_problem_is_reported(tmp_path):
    (tmp_path / "db.py").write_text(VULNERABLE, encoding="utf-8")
    payload = {
        "hook_event_name": "AfterTool",
        "tool_name": "write_file",
        "cwd": str(tmp_path),
        "tool_input": {"file_path": str(tmp_path / "db.py"), "content": VULNERABLE},
    }
    code, message = run(payload, tmp_path)
    assert code == EXIT_FINDINGS and "ZTG-PY-001" in message


def test_a_clean_codex_edit_costs_nothing(tmp_path):
    (tmp_path / "util.py").write_text(CLEAN, encoding="utf-8")
    payload = {
        "hook_event_name": "PostToolUse",
        "tool_name": "apply_patch",
        "cwd": str(tmp_path),
        "tool_input": {"command": "*** Begin Patch\n*** Update File: util.py\n*** End Patch"},
    }
    assert run(payload, tmp_path) == (EXIT_OK, "")


def test_a_deleted_file_is_not_scanned(tmp_path):
    payload = {
        "hook_event_name": "PostToolUse",
        "tool_name": "apply_patch",
        "cwd": str(tmp_path),
        "tool_input": {"command": "*** Begin Patch\n*** Delete File: gone.py\n*** End Patch"},
    }
    assert run(payload, tmp_path) == (EXIT_OK, "")
