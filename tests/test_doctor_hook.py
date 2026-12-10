"""`doctor` notices a hook that is installed and does not protect anything (issue #197)."""

import io
import json
import sys
import sysconfig
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from zero_token_guard import failures, selftest
from zero_token_guard.config import CONFIG_NAME
from zero_token_guard.detectors import Detector
from zero_token_guard.doctor import INFO, OK, WARN, run_checks
from zero_token_guard.hook import EXIT_OK, main
from zero_token_guard.install import HOOK_COMMAND, global_settings, install, project_settings
from zero_token_guard.session import CACHE_DIR_ENV

PYTHON = Path(sys.executable).as_posix()
MODULE = [sys.executable, "-m", "zero_token_guard", "hook"]


@pytest.fixture
def env(tmp_path):
    return {
        "CLAUDE_CONFIG_DIR": str(tmp_path / "claude"),
        "HOME": str(tmp_path / "home"),
        CACHE_DIR_ENV: str(tmp_path / "cache"),
    }


@pytest.fixture
def project(tmp_path):
    folder = tmp_path / "project"
    folder.mkdir()
    return folder


def checks(project, env, hook_test=lambda start: "", which=lambda name: f"/usr/bin/{name}"):
    return {c.name: c for c in run_checks(project, env, which=which, hook_test=hook_test)}


def turn_off(path, value=True):
    data = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data | {"disableAllHooks": value}), encoding="utf-8")


# --- hooks turned off in the settings ---------------------------------------------------------


def places(project, env):
    settings = project_settings(project)
    return {
        "local": settings.with_name("settings.local.json"),
        "project": settings,
        "user": global_settings(env),
    }


@pytest.mark.parametrize("place", ["local", "project", "user"])
def test_hooks_turned_off_in_any_file(project, env, place):
    install(project_settings(project), command=HOOK_COMMAND)
    turn_off(places(project, env)[place])
    found = checks(project, env)["Claude Code hook"]
    assert found.status == WARN and "disableAllHooks is on in" in found.detail


@pytest.mark.parametrize(
    ("values", "status"),
    [  # checked with Claude Code 2.1.341: the most specific file that has the setting decides
        ({"user": True, "project": False}, OK),
        ({"project": True, "local": False}, OK),
        ({"project": False, "local": True}, WARN),
    ],
)
def test_the_most_specific_file_decides(project, env, values, status):
    install(project_settings(project), command=HOOK_COMMAND)
    for place, value in values.items():
        turn_off(places(project, env)[place], value)
    assert checks(project, env)["Claude Code hook"].status == status


# --- running the hook -------------------------------------------------------------------------


def test_this_installation_works():
    assert selftest.run_hook_test(MODULE) == ""


def test_the_settings_of_the_user_do_not_change_the_result(tmp_path, monkeypatch):
    (tmp_path / CONFIG_NAME).write_text("[detectors]\npython = false\n", encoding="utf-8")
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    assert selftest.run_hook_test(MODULE) == ""


@pytest.mark.parametrize(
    ("code", "problem"),
    [
        ("pass", "a file with a known problem was not reported (exit 0)"),
        ("import sys; sys.exit(2)", "a file with a known problem was not reported (exit 2)"),
        ("import missing_module", "a file with a known problem was not reported (exit 1)"),
        (
            "import sys; sys.stderr.write('ZTG-PY-002'); sys.exit(2)",
            "a clean file was not accepted in silence (exit 2)",
        ),
    ],
)
def test_a_hook_that_does_not_work(code, problem):
    assert selftest.run_hook_test([sys.executable, "-c", code]) == problem


def test_a_program_that_cannot_start(tmp_path):
    problem = selftest.run_hook_test([str(tmp_path / "missing"), "hook"])
    assert problem == "it could not run (FileNotFoundError)"


def test_the_result_is_in_the_report(project, env):
    install(project_settings(project), command=HOOK_COMMAND)
    assert checks(project, env)["hook test"].status == OK
    found = checks(project, env, hook_test=lambda start: "it broke")["hook test"]
    assert (found.status, found.detail) == (WARN, "it broke, so edits are not checked")


def test_nothing_is_run_when_the_hook_is_not_installed(project, env):
    def never(start):
        raise AssertionError("nothing to run")

    assert "hook test" not in checks(project, env, hook_test=never)


# --- only our own program is started ----------------------------------------------------------


def test_the_program_of_the_path_is_started(tmp_path):
    start = selftest.trusted_start(HOOK_COMMAND, tmp_path, lambda name: f"/usr/bin/{name}")
    assert start == ["/usr/bin/zero-token-guard", "hook"]


def test_this_python_is_started(tmp_path):
    command = f'"{PYTHON}" -m zero_token_guard hook'
    assert selftest.trusted_start(command, tmp_path) == [PYTHON, *MODULE[1:]]


def test_the_script_of_this_installation_is_started(tmp_path, monkeypatch):
    monkeypatch.setattr(sysconfig, "get_path", lambda name: str(tmp_path))
    program = tmp_path / "zero-token-guard.exe"
    program.write_text("", encoding="utf-8")
    command = f'"{program.as_posix()}" hook'
    assert selftest.trusted_start(command, tmp_path) == [program.as_posix(), "hook"]


def test_a_program_of_the_project_is_never_started(project, env):
    """The settings may come from a repository that somebody else wrote."""
    program = project / "zero-token-guard.exe"
    program.write_text("", encoding="utf-8")

    def never(start):
        raise AssertionError(f"started {start}")

    commands = [
        f'"{program.as_posix()}" hook',
        "python tools/zero-token-guard hook",
        f'"{PYTHON}" -c "print(1)" zero-token-guard hook',
        f"{PYTHON} -m zero_token_guard hook; echo zero-token-guard hook",
    ]
    for command in commands:
        assert selftest.trusted_start(command, project) is None, command
    # On Windows, `which` looks in the current folder first.
    assert selftest.trusted_start(HOOK_COMMAND, project, lambda name: str(program)) is None

    install(project_settings(project), command=commands[0])
    assert checks(project, env, hook_test=never)["hook test"].status == INFO


# --- checks that failed -----------------------------------------------------------------------


class Broken(Detector):
    name = "broken"

    def scan(self, source):
        raise RuntimeError(f"secret in {source.path}")


def test_a_check_that_fails_is_remembered_and_shown(project, env):
    (project / "app.py").write_text("x = 1\n", encoding="utf-8")
    payload = {
        "hook_event_name": "PostToolUse",
        "tool_name": "Write",
        "tool_input": {"file_path": str(project / "app.py")},
    }
    assert "failed checks" not in checks(project, env)
    for _ in range(2):
        stdin = io.BytesIO(json.dumps(payload).encode())
        hook_env = env | {"CLAUDE_PROJECT_DIR": str(project)}
        assert main(stdin, io.BytesIO(), [Broken()], env=hook_env) == EXIT_OK
    found = checks(project, env)["failed checks"]
    assert found.status == INFO
    assert found.detail.startswith("2 times in the last 7 days")
    assert found.detail.endswith("(broken: RuntimeError)")

    stored = (Path(env[CACHE_DIR_ENV]) / failures.FILE_NAME).read_text(encoding="utf-8")
    assert "secret" not in stored and "app.py" not in stored


def test_an_internal_error_is_remembered(env, monkeypatch):
    from zero_token_guard import hook

    def broken(*args):
        raise KeyError("secret")

    monkeypatch.setattr(hook, "edited_paths", broken)
    assert main(io.BytesIO(b"{}"), io.BytesIO(), env=env) == EXIT_OK
    assert [error for _, error in failures.recent(env)] == ["hook: KeyError"]


def test_old_and_damaged_lines_are_not_shown(env):
    day = 24 * 3600
    failures.record(["old: timeout"], env, now=1_000_000)
    path = Path(env[CACHE_DIR_ENV]) / failures.FILE_NAME
    with path.open("a", encoding="utf-8") as stream:
        stream.write('{"date": 1\n[]\n{"date": "x", "error": 1}\n\n')
    failures.record(["new: timeout"], env, now=1_000_000 + 8 * day)
    assert failures.recent(env, now=1_000_000 + 8 * day) == [(1_000_000 + 8 * day, "new: timeout")]


def test_the_record_does_not_grow_forever(env):
    for _ in range(60):
        failures.record(["some-check: timeout"] * 20, env)
    path = Path(env[CACHE_DIR_ENV]) / failures.FILE_NAME
    assert path.stat().st_size < failures.MAX_BYTES + 5_000


def test_hooks_that_fail_at_once_leave_a_readable_record(env):
    with ThreadPoolExecutor(16) as pool:
        list(pool.map(lambda n: failures.record([f"check-{n}: timeout"], env), range(64)))
    found = [error for _, error in failures.recent(env)]
    assert found and set(found) <= {f"check-{n}: timeout" for n in range(64)}


def test_the_record_never_raises(tmp_path):
    file = tmp_path / "file"
    file.write_text("", encoding="utf-8")
    failures.record(["a: timeout"], {CACHE_DIR_ENV: str(file)})
    assert failures.recent({CACHE_DIR_ENV: str(file)}) == []
    failures.record(["a: timeout"], {})
    assert failures.recent({}) == []
