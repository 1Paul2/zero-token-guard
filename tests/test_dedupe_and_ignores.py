"""Repeated findings and inline ignores (issue #12)."""

import io
import json

import pytest

from zero_token_guard.detectors import Detector
from zero_token_guard.findings import Finding, Severity
from zero_token_guard.hook import EXIT_FINDINGS, EXIT_OK, main
from zero_token_guard.runner import scan_file, scan_files
from zero_token_guard.session import CACHE_DIR_ENV, SessionMemory
from zero_token_guard.suppress import ignored_ids


class Marker(Detector):
    """Flags every line containing DANGER (rule ZTG-TEST-001, CWE-000)."""

    name = "marker"

    def __init__(self, word="DANGER", rule_id="ZTG-TEST-001", cwe="CWE-000"):
        self.word, self.rule_id, self.cwe = word, rule_id, cwe

    def scan(self, source):
        return [
            Finding(source.path, n, self.rule_id, "Test", Severity.HIGH, "", "fix", self.cwe)
            for n, line in enumerate(source.lines, 1)
            if self.word in line
        ]


@pytest.fixture
def project(tmp_path):
    root = tmp_path / "project"
    root.mkdir()
    env = {"CLAUDE_PROJECT_DIR": str(root), CACHE_DIR_ENV: str(tmp_path / "cache")}
    return root, env


def edit(root, env, content, session="session-1", name="app.py", detectors=None, **kwargs):
    path = root / name
    path.write_text(content, encoding="utf-8")
    payload = {
        "session_id": session,
        "hook_event_name": "PostToolUse",
        "tool_name": "Edit",
        "tool_input": {"file_path": str(path)},
    }
    stderr = io.BytesIO()
    code = main(
        stdin=io.BytesIO(json.dumps(payload).encode()),
        stderr=stderr,
        detectors=detectors or [Marker()],
        env=env,
        **kwargs,
    )
    return code, stderr.getvalue().decode()


# --- repeated findings ----------------------------------------------------------------------


def test_same_finding_is_reported_twice_then_silenced(project):
    root, env = project
    codes = [edit(root, env, "x = 'DANGER'\n")[0] for _ in range(4)]
    assert codes == [EXIT_FINDINGS, EXIT_FINDINGS, EXIT_OK, EXIT_OK]


def test_moving_the_line_keeps_the_same_fingerprint(project):
    root, env = project
    edit(root, env, "x = 'DANGER'\n")
    edit(root, env, "import os\n\nx = 'DANGER'\n")
    assert edit(root, env, "import os\nimport sys\n\n\nx = 'DANGER'\n")[0] == EXIT_OK


def test_only_new_findings_are_reported(project):
    root, env = project
    for _ in range(2):
        edit(root, env, "a = 'DANGER'\n")
    code, message = edit(root, env, "a = 'DANGER'\nb = 'DANGER'\n")
    assert code == EXIT_FINDINGS
    assert message.splitlines() == [
        "zero-token-guard found 1 problem:",
        "app.py:2  ZTG-TEST-001 Test (CWE-000)  fix",
    ]


def test_another_session_reports_again(project):
    root, env = project
    for _ in range(3):
        edit(root, env, "x = 'DANGER'\n", session="session-1")
    assert edit(root, env, "x = 'DANGER'\n", session="session-2")[0] == EXIT_FINDINGS


def test_repeat_limit_is_configurable(project):
    root, env = project
    once = [edit(root, env, "DANGER\n", repeat_limit=1)[0] for _ in range(2)]
    assert once == [EXIT_FINDINGS, EXIT_OK]
    always = [edit(root, env, "DANGER\n", session="s2", repeat_limit=None)[0] for _ in range(4)]
    assert always == [EXIT_FINDINGS] * 4


def test_without_session_id_nothing_is_silenced(project):
    root, env = project
    codes = [edit(root, env, "DANGER\n", session=None)[0] for _ in range(4)]
    assert codes == [EXIT_FINDINGS] * 4


def test_manual_scan_never_deduplicates(project):
    """`scan` (#27) and the pre-commit check (#28) use the runner directly."""
    root, env = project
    for _ in range(3):
        edit(root, env, "x = 'DANGER'\n")
    assert len(scan_files([root / "app.py"], [Marker()]).findings) == 1


def test_the_cache_stores_no_code_and_no_private_path(project, tmp_path):
    root, env = project
    edit(root, env, "key = 'SECRET-VALUE-DANGER'\n")
    [cache_file] = (tmp_path / "cache" / "sessions").glob("*.json")
    text = cache_file.read_text(encoding="utf-8")
    assert "SECRET-VALUE" not in text
    assert "session-1" not in text and "session-1" not in cache_file.name
    data = json.loads(text)
    assert list(data["files"]) == ["app.py"]  # the path inside the project, and nothing else
    # JSON writes the backslashes of Windows twice, so every form of the folder is tried.
    for folder in (str(root), root.as_posix(), json.dumps(str(root))[1:-1], root.name):
        assert folder not in text
    assert list(data["counts"].values()) == [1]


def test_a_corrupted_cache_is_ignored(project, tmp_path):
    root, env = project
    edit(root, env, "DANGER\n")
    [cache_file] = (tmp_path / "cache" / "sessions").glob("*.json")
    cache_file.write_text("{not json", encoding="utf-8")
    assert edit(root, env, "DANGER\n")[0] == EXIT_FINDINGS


def test_an_unusable_cache_folder_disables_the_memory(project, tmp_path):
    root, env = project
    blocker = tmp_path / "blocker"
    blocker.write_text("a file, not a folder", encoding="utf-8")
    env = {**env, CACHE_DIR_ENV: str(blocker)}
    codes = [edit(root, env, "DANGER\n")[0] for _ in range(3)]
    assert codes == [EXIT_FINDINGS] * 3


def test_memory_needs_a_session_id():
    assert SessionMemory.for_session("", env={CACHE_DIR_ENV: "x"}) is None
    assert SessionMemory.for_session(None, env={CACHE_DIR_ENV: "x"}) is None


# --- inline ignores -------------------------------------------------------------------------


def scan_text(tmp_path, text, name="app.py", detectors=None):
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return [f.line for f in scan_file(path, detectors or [Marker()]).findings]


@pytest.mark.parametrize(
    "text",
    [
        "x = 'DANGER'  # ztg-ignore: CWE-000\n",
        "x = 'DANGER'  # ztg-ignore: ZTG-TEST-001\n",
        "# ztg-ignore: CWE-000\nx = 'DANGER'\n",
        "x = 'DANGER'  # ZTG-IGNORE: cwe-000\n",
        "x = 'DANGER'  # ztg-ignore: CWE-1, CWE-000\n",
    ],
)
def test_python_ignore_comments(tmp_path, text):
    assert scan_text(tmp_path, text) == []


@pytest.mark.parametrize(
    "text",
    [
        "el.x = 'DANGER'; // ztg-ignore: CWE-000\n",
        "// ztg-ignore: ZTG-TEST-001\nel.x = 'DANGER';\n",
    ],
)
def test_js_ignore_comments(tmp_path, text):
    assert scan_text(tmp_path, text, name="app.js") == []


@pytest.mark.parametrize(
    "text",
    [
        "x = 'DANGER'  # ztg-ignore\n",  # no rule named: blanket ignores do not exist
        "x = 'DANGER'  # ztg-ignore:\n",
        "x = 'DANGER'  # ztg-ignore: CWE-89\n",  # another rule
        "# ztg-ignore: CWE-000\n\nx = 'DANGER'\n",  # two lines above
    ],
)
def test_ignores_that_do_not_apply(tmp_path, text):
    assert len(scan_text(tmp_path, text)) == 1


def test_ignore_only_silences_the_named_rule(tmp_path):
    detectors = [Marker(), Marker("DANGER", rule_id="ZTG-OTHER-002", cwe="CWE-999")]
    path = tmp_path / "app.py"
    path.write_text("x = 'DANGER'  # ztg-ignore: CWE-000\n", encoding="utf-8")
    assert [f.rule_id for f in scan_file(path, detectors).findings] == ["ZTG-OTHER-002"]


def test_ignored_ids_parsing():
    assert ignored_ids("x  # ztg-ignore: CWE-89, ZTG-PY-001") == {"cwe-89", "ztg-py-001"}
    assert ignored_ids("no directive here") == set()
