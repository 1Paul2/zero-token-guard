"""The measurement on real projects (issue #178), tried on a small local repository."""

import importlib.util
import json
import re
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def script():
    spec = importlib.util.spec_from_file_location(
        "measure_projects", ROOT / "scripts" / "measure_projects.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def project(script, tmp_path, monkeypatch):
    """One project already downloaded, with a vulnerable file, and no reports expected."""
    copy = tmp_path / "copy"
    copy.mkdir()
    (copy / "app.py").write_text("eval(x)\n")
    (copy / "requirements.txt").write_text("flask-secure-sessions-helper\n")
    expected = tmp_path / "projects.json"
    expected.write_text(
        json.dumps([{"repository": "a/b", "version": "1", "commit": "c" * 40, "reports": {}}])
    )
    monkeypatch.setattr(script, "EXPECTED", expected)
    monkeypatch.setattr(script, "ROOT", tmp_path)
    monkeypatch.setattr(script, "download", lambda *args: copy)
    return expected


def test_a_new_report_fails_until_it_is_accepted(script, project, capsys):
    assert script.main([]) == 1
    assert "ZTG-PY-002: 0 before, 1 now" in capsys.readouterr().out
    assert script.main(["--update"]) == 0
    # The package that does not exist is not counted: that answer comes from the network.
    assert json.loads(project.read_text())[0]["reports"] == {"ZTG-PY-002": 1}
    assert script.main([]) == 0


def test_show_prints_each_report(script, project, capsys):
    script.main(["--show"])
    assert "app.py:1  ZTG-PY-002" in capsys.readouterr().out


def test_download_gets_one_commit_and_reuses_it(script, tmp_path, monkeypatch):
    commands = []

    def fake_git(command, cwd, **kwargs):
        commands.append(command[1:])
        (cwd / ".git").mkdir(exist_ok=True)

    monkeypatch.setattr(subprocess, "run", fake_git)
    first = script.download("a/b", "c" * 40, tmp_path)
    assert ["fetch", "--quiet", "--depth", "1", "https://github.com/a/b.git", "c" * 40] in commands
    count = len(commands)
    assert script.download("a/b", "c" * 40, tmp_path) == first
    assert len(commands) == count


def test_projects_are_fixed_to_a_commit():
    projects = json.loads((ROOT / "tests" / "projects.json").read_text(encoding="utf-8"))
    assert len(projects) >= 5
    for project in projects:
        assert re.fullmatch(r"[0-9a-f]{40}", project["commit"])
        assert project["reports"], f"{project['repository']}: run the script with --update"
