"""Config file `.zero-token-guard.toml` (issue #22)."""

import io
import json
import os
import textwrap

import pytest

from fakes import PERSONAL_EMAIL
from zero_token_guard.config import CONFIG_NAME, Config, find_config, load_config, parse_config
from zero_token_guard.findings import Severity
from zero_token_guard.session import CACHE_DIR_ENV

FULL = """
min_severity = "medium"
max_findings = 3
max_file_size = 2000
time_budget = 2.5
repeat_limit = 0
ignore = ["generated/", "*.min.js"]

[detectors]
packages = false
javascript = false

[personal-data]
allow = ["me@company.com", "company.com"]

[commit-email]
mode = "block"
allow = ["me@company.com"]
"""


def write(folder, text):
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / CONFIG_NAME
    path.write_text(textwrap.dedent(text), encoding="utf-8")
    return path


def env_for(home):
    return {"HOME": str(home), "USERPROFILE": str(home)}


# --- defaults and a valid file --------------------------------------------------------------


def test_defaults_without_a_file(tmp_path):
    config = load_config(tmp_path / "project", env_for(tmp_path / "home"))
    assert config == Config()
    assert config.path is None and config.problems == () and config.warning() == ""
    assert [d.name for d in config.detectors()] == [
        "secrets",
        "personal-data",
        "packages",
        "vulnerabilities",
        "sources",
        "python",
        "javascript",
        "php",
        "go",
        "java",
        "csharp",
        "ruby",
        "templates",
        "workflows",
        "containers",
        "supabase",
        "firebase",
        "terraform",
        "shell",
        "agent-config",
        "hidden-text",
    ]
    assert (config.min_severity, config.max_findings, config.time_budget) == (Severity.HIGH, 5, 5.0)
    assert (config.repeat_limit, config.max_file_size, config.commit_email_mode) == (
        2,
        1_000_000,
        "warn",
    )


def test_a_valid_file(tmp_path):
    path = write(tmp_path, FULL)
    config = load_config(tmp_path, env_for(tmp_path / "home"))
    assert config.path == path and config.problems == ()
    assert config.min_severity is Severity.MEDIUM
    assert (config.max_findings, config.max_file_size, config.time_budget) == (3, 2000, 2.5)
    assert config.repeat_limit is None  # 0 = report every time
    assert config.ignore == ("generated/", "*.min.js")
    assert [d.name for d in config.detectors()] == [
        "secrets",
        "personal-data",
        "vulnerabilities",
        "sources",
        "python",
        "php",
        "go",
        "java",
        "csharp",
        "ruby",
        "templates",
        "workflows",
        "containers",
        "supabase",
        "firebase",
        "terraform",
        "shell",
        "agent-config",
        "hidden-text",
    ]
    assert config.personal_data_allow == ("me@company.com", "company.com")
    assert (config.commit_email_mode, config.commit_email_allow) == ("block", ("me@company.com",))


def test_personal_data_allowlist_reaches_the_detector(tmp_path):
    write(tmp_path, f'[personal-data]\nallow = ["{PERSONAL_EMAIL}"]\n')
    config = load_config(tmp_path, env_for(tmp_path / "home"))
    [detector] = [d for d in config.detectors() if d.name == "personal-data"]
    assert PERSONAL_EMAIL.casefold() in detector.allowlist


# --- where the file is found ----------------------------------------------------------------


def test_project_file_comes_first(tmp_path):
    project = write(tmp_path / "project", "max_findings = 2\n")
    write(tmp_path / "home", "max_findings = 9\n")
    assert find_config(tmp_path / "project", env_for(tmp_path / "home")) == project
    assert load_config(tmp_path / "project", env_for(tmp_path / "home")).max_findings == 2


def test_home_file_is_the_fallback(tmp_path):
    home = write(tmp_path / "home", "max_findings = 9\n")
    (tmp_path / "project").mkdir()
    assert find_config(tmp_path / "project", env_for(tmp_path / "home")) == home
    assert load_config(tmp_path / "project", env_for(tmp_path / "home")).max_findings == 9


def test_a_bom_is_accepted(tmp_path):
    (tmp_path / CONFIG_NAME).write_text("max_findings = 4\n", encoding="utf-8-sig")
    assert load_config(tmp_path, {}).max_findings == 4


# --- invalid files --------------------------------------------------------------------------


def test_invalid_toml_gives_defaults_and_one_warning(tmp_path):
    write(tmp_path, "max_findings = 3\nmin_severity = high\n")
    config = load_config(tmp_path, {})
    assert config == Config(path=tmp_path / CONFIG_NAME)
    assert config.warning() == f"{CONFIG_NAME}: not valid TOML (line 2) (defaults used)"


def test_unreadable_file(tmp_path):
    (tmp_path / CONFIG_NAME).write_bytes(b"\xff\xfe\x00bad")
    config = load_config(tmp_path, {})
    assert config.problems and config.max_findings == 5


@pytest.mark.parametrize(
    ("data", "problem"),
    [
        ({"min_severity": "urgent"}, "min_severity must be low, medium, high or critical"),
        ({"max_findings": 0}, "max_findings must be a whole number from 1 to 100"),
        ({"max_findings": "5"}, "max_findings must be a whole number from 1 to 100"),
        ({"max_findings": True}, "max_findings must be a whole number from 1 to 100"),
        ({"max_file_size": -1}, "max_file_size must be a whole number from 1 to 100000000"),
        ({"time_budget": 0}, "time_budget must be a number of seconds above 0 and up to 15"),
        ({"time_budget": 60}, "time_budget must be a number of seconds above 0 and up to 15"),
        ({"repeat_limit": -1}, "repeat_limit must be a whole number, 0 or more"),
        ({"ignore": "generated/"}, "ignore must be a list of patterns"),
        ({"ignore": ["a", 3]}, "ignore must be a list of patterns"),
        ({"detectors": ["secrets"]}, "detectors must be a table such as [detectors]"),
        ({"detectors": {"secrets": "no"}}, "detectors.secrets must be true or false"),
        ({"detectors": {"sql": False}}, "unknown detector sql"),
        ({"personal-data": {"allow": "a@b.c"}}, "personal-data.allow must be a list of strings"),
        ({"personal-data": {"mode": "warn"}}, "unknown setting personal-data.mode"),
        ({"personal-data": "x"}, "personal-data must be a table such as [personal-data]"),
        ({"commit-email": {"mode": "loud"}}, "commit-email.mode must be warn, block or off"),
        ({"max_finding": 3}, "unknown setting max_finding"),
    ],
)
def test_a_wrong_setting_keeps_its_default(data, problem):
    config = parse_config(data)
    assert config.problems == (problem,)
    assert config == Config()  # every value is still the default


def test_good_settings_survive_a_bad_neighbour():
    config = parse_config({"max_findings": 2, "min_severity": "urgent"})
    assert config.max_findings == 2 and config.min_severity is Severity.HIGH
    assert len(config.problems) == 1


def test_disabling_every_detector():
    names = ["secrets", "personal-data", "packages", "vulnerabilities", "sources", "python"]
    names += [
        "javascript",
        "php",
        "go",
        "java",
        "csharp",
        "ruby",
        "templates",
        "workflows",
        "containers",
        "supabase",
        "firebase",
    ]
    names += ["terraform", "shell", "agent-config", "hidden-text"]
    assert parse_config({"detectors": dict.fromkeys(names, False)}).detectors() == []


# --- the hook uses the config ---------------------------------------------------------------


def run_hook(root, text, name="app.py"):
    from zero_token_guard.hook import main

    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    payload = {"session_id": "s", "tool_name": "Write", "tool_input": {"file_path": str(path)}}
    stderr = io.BytesIO()
    code = main(
        stdin=io.BytesIO(json.dumps(payload).encode()),
        stderr=stderr,
        env={"CLAUDE_PROJECT_DIR": str(root), CACHE_DIR_ENV: os.environ[CACHE_DIR_ENV]},
    )
    return code, stderr.getvalue().decode()


EVAL = "eval(user_input)\n"


def test_hook_default_reports(tmp_path):
    assert run_hook(tmp_path, EVAL)[0] == 2


def test_hook_disabled_detector(tmp_path):
    write(tmp_path, "[detectors]\npython = false\n")
    assert run_hook(tmp_path, EVAL) == (0, "")


def test_hook_ignore_patterns(tmp_path):
    write(tmp_path, 'ignore = ["scripts/"]\n')
    assert run_hook(tmp_path, EVAL, "scripts/tool.py") == (0, "")
    assert run_hook(tmp_path, EVAL, "src/tool.py")[0] == 2


def test_hook_max_file_size(tmp_path):
    write(tmp_path, "max_file_size = 10\n")
    assert run_hook(tmp_path, EVAL) == (0, "")


def test_hook_min_severity(tmp_path):
    phone = 'phone = "+506 8765 4321"\n'
    assert run_hook(tmp_path, phone) == (0, "")
    write(tmp_path, 'min_severity = "medium"\n')
    assert run_hook(tmp_path, phone)[0] == 2


def test_hook_max_findings(tmp_path):
    write(tmp_path, "max_findings = 1\n")
    _, message = run_hook(tmp_path, "eval(a)\neval(b)\neval(c)\n")
    assert message.splitlines()[-1] == "+2 more"


def test_hook_repeat_limit_zero_reports_every_time(tmp_path):
    write(tmp_path, "repeat_limit = 0\n")
    results = [run_hook(tmp_path, EVAL)[0] for _ in range(4)]
    assert results == [2, 2, 2, 2]


def test_hook_default_repeat_limit(tmp_path):
    results = [run_hook(tmp_path, EVAL)[0] for _ in range(4)]
    assert results == [2, 2, 0, 0]


def test_hook_warns_about_a_broken_config_only_when_clean(tmp_path):
    write(tmp_path, "max_findings = [\n")
    code, message = run_hook(tmp_path, "x = 1\n")
    assert code == 0
    assert message == (
        f"zero-token-guard: {CONFIG_NAME}: not valid TOML (line 2) (defaults used)\n"
    )
    code, message = run_hook(tmp_path, EVAL)
    assert code == 2 and CONFIG_NAME not in message  # never adds tokens to a report


class OldTomlError(ValueError):
    """How Python 3.11 to 3.13 report a TOML error: the line is only in the message."""


def test_error_line_on_every_python_version():
    from zero_token_guard.config import _error_line

    assert _error_line(OldTomlError("Invalid value (at line 2, column 16)")) == 2
    new = OldTomlError("Invalid value")
    new.lineno = 7  # Python 3.14 and later
    assert _error_line(new) == 7
    end = OldTomlError("Unclosed array (at end of document)")
    assert _error_line(end, "max_findings = [\n") == 2  # what Python 3.14 reports
    assert _error_line(end) is None
    assert _error_line(OldTomlError("Invalid value")) is None
