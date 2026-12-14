"""`zero-token-guard doctor` (issue #25)."""

import io
import shutil
import subprocess

import pytest

from fakes import PERSONAL_EMAIL
from zero_token_guard import cli
from zero_token_guard.config import CONFIG_NAME
from zero_token_guard.detectors.packages.registry import PackageInfo
from zero_token_guard.doctor import INFO, OK, WARN, program_found, run_checks, run_doctor
from zero_token_guard.git_hook import install_git_hook
from zero_token_guard.install import HOOK_COMMAND, install, project_settings

needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")


def on_path(name):
    return "/usr/bin/" + name


class Offline:
    def lookup(self, ecosystem, name):
        return None if ecosystem == "pypi" else PackageInfo(True)


@pytest.fixture
def env(tmp_path):
    return {"CLAUDE_CONFIG_DIR": str(tmp_path / "claude"), "HOME": str(tmp_path / "home")}


@pytest.fixture
def project(tmp_path):
    folder = tmp_path / "project"
    folder.mkdir()
    return folder


def works(start):
    return ""


def checks(project, env, **kwargs):
    kwargs.setdefault("which", on_path)
    kwargs.setdefault("hook_test", works)
    return {c.name: c for c in run_checks(project, env, **kwargs)}


def doctor(project, env, **kwargs):
    out = io.StringIO()
    kwargs.setdefault("which", on_path)
    kwargs.setdefault("hook_test", works)
    code = run_doctor(out, project, env, **kwargs)
    return code, out.getvalue()


# --- Claude Code hook -----------------------------------------------------------------------


def test_nothing_installed(project, env):
    hook = checks(project, env)["Claude Code hook"]
    assert hook.status == WARN and "zero-token-guard install" in hook.fix


def test_installed_in_the_project(project, env):
    install(project_settings(project), command=HOOK_COMMAND)
    hook = checks(project, env)["Claude Code hook"]
    assert hook.status == OK and "this project" in hook.detail


def test_installed_globally(project, env, tmp_path):
    install(tmp_path / "claude" / "settings.json", command=HOOK_COMMAND)
    hook = checks(project, env)["Claude Code hook"]
    assert hook.status == OK and "global" in hook.detail


def test_installed_twice(project, env, tmp_path):
    install(project_settings(project), command=HOOK_COMMAND)
    install(tmp_path / "claude" / "settings.json", command=HOOK_COMMAND)
    hook = checks(project, env)["Claude Code hook"]
    assert hook.status == WARN and "runs twice" in hook.detail


def test_installed_but_the_program_is_gone(project, env):
    install(project_settings(project), command='"C:/old venv/zero-token-guard.exe" hook')
    hook = checks(project, env)["Claude Code hook"]
    assert hook.status == WARN and "not found" in hook.detail
    assert "uninstall" in hook.fix


def test_installed_by_an_earlier_version(project, env):
    path = project_settings(project)
    install(path, command=HOOK_COMMAND)
    text = path.read_text(encoding="utf-8")
    path.write_text(text.replace("|Bash|PowerShell", ""), encoding="utf-8")
    hook = checks(project, env)["Claude Code hook"]
    assert hook.status == WARN and "earlier version" in hook.detail
    assert hook.fix == "zero-token-guard install"


def test_a_broken_settings_file(project, env):
    path = project_settings(project)
    path.parent.mkdir()
    path.write_text("{", encoding="utf-8")
    hook = checks(project, env)["Claude Code hook"]
    assert hook.status == WARN and "not valid JSON" in hook.detail


@pytest.mark.parametrize(
    ("command", "found"),
    [
        ("zero-token-guard hook", True),
        ('"{exe}" hook', True),
        ('"{missing}" -m zero_token_guard hook', False),
    ],
)
def test_program_found(tmp_path, command, found):
    exe = tmp_path / "zero-token-guard.exe"
    exe.write_text("", encoding="utf-8")
    command = command.format(exe=exe.as_posix(), missing=(tmp_path / "py.exe").as_posix())
    assert program_found(command, which=on_path) is found
    assert not program_found("zero-token-guard hook", which=lambda name: None)


# --- config, detectors and network ----------------------------------------------------------


def test_defaults(project, env):
    found = checks(project, env)
    assert found["config"].status == OK and "defaults" in found["config"].detail
    assert found["detectors"].detail == (
        "secrets, personal-data, packages, vulnerabilities, lockfiles, python, javascript"
    )
    assert found["package registries"].status == OK
    assert found["vulnerability database"].status == OK


def test_a_broken_config(project, env):
    (project / CONFIG_NAME).write_text("max_findings = [\n", encoding="utf-8")
    assert checks(project, env)["config"].status == WARN


def test_turned_off_detectors(project, env):
    (project / CONFIG_NAME).write_text("[detectors]\npackages = false\n", encoding="utf-8")
    found = checks(project, env)
    assert found["detectors"].detail.endswith("(off: packages)")
    assert found["package registries"].status == INFO  # not asked at all


def test_a_registry_that_does_not_answer(project, env):
    registry = checks(project, env, registry=Offline())["package registries"]
    assert registry.status == WARN and registry.detail.startswith("PyPI did not answer")


class OsvOffline:
    def query(self, keys):
        return None


def test_osv_that_does_not_answer(project, env):
    found = checks(project, env, database=OsvOffline())["vulnerability database"]
    assert found.status == WARN and found.detail.startswith("OSV did not answer")
    assert doctor(project, env, database=OsvOffline())[0] == 1


def test_osv_is_not_asked_when_its_detector_is_off(project, env):
    config = "[detectors]\nvulnerabilities = false\n"
    (project / CONFIG_NAME).write_text(config, encoding="utf-8")
    assert checks(project, env, database=OsvOffline())["vulnerability database"].status == INFO


# --- git: pre-commit check and commit email -------------------------------------------------


def test_outside_a_repository(project, env):
    found = checks(project, env)
    assert found["pre-commit check"].status == INFO
    assert found["commit email"].status == INFO


@needs_git
def test_in_a_repository(project, env):
    def git(*args):
        subprocess.run(["git", *args], cwd=project, check=True, capture_output=True)

    git("init", "-q")
    # Without a name, git cannot build the commit identity on Linux and the check is skipped.
    git("config", "user.name", "Test")
    git("config", "user.email", PERSONAL_EMAIL)
    git("remote", "add", "origin", "git@github.com:someone/project.git")
    found = checks(project, env)
    assert (
        found["pre-commit check"].status == INFO and "--git-hook" in found["pre-commit check"].fix
    )
    assert found["commit email"].status == WARN
    assert PERSONAL_EMAIL not in found["commit email"].detail  # masked

    install_git_hook(project, "zero-token-guard")
    git("config", "user.email", "1+someone@users.noreply.github.com")
    found = checks(project, env)
    assert found["pre-commit check"].status == OK
    assert found["commit email"].status == OK


# --- the report -----------------------------------------------------------------------------


def test_report_fits_on_one_screen_even_with_every_warning(project, env):
    (project / CONFIG_NAME).write_text("max_findings = [\n", encoding="utf-8")
    code, report = doctor(project, env, registry=Offline())
    lines = report.splitlines()
    assert code == 1 and len(lines) <= 20
    assert all(len(line) <= 100 for line in lines)  # paths inside the project are relative
    assert f"fix: edit {CONFIG_NAME}" in report
    assert lines[0].startswith("OK    version: zero-token-guard ")
    assert all(line[:4] in {"OK  ", "WARN", "--  ", "    "} for line in lines)


def test_all_good_exits_zero(project, env):
    install(project_settings(project), command=HOOK_COMMAND)
    code, report = doctor(project, env)
    assert code == 0 and "WARN" not in report


def test_cli(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path / "claude"))
    assert cli.main(["doctor"]) == 1  # the hook is not installed
    assert "Claude Code hook: not installed" in capsys.readouterr().out
