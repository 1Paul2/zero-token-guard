"""`zero-token-guard install` (issue #23)."""

import fnmatch
import json
import re
import sys
from pathlib import Path, PurePosixPath

import pytest

from zero_token_guard import cli
from zero_token_guard.hook import FILE_EDIT_TOOLS
from zero_token_guard.install import (
    HOOK_COMMAND,
    MATCHER,
    STOP_EVENTS,
    SettingsError,
    entries,
    global_settings,
    hook_command,
    hook_entry,
    install,
    install_check_entry,
    installed_commands,
    is_our_command,
    project_settings,
    shell_path,
)
from zero_token_guard.shell_changes import SHELL_TOOLS

OTHER_SETTINGS = {
    "permissions": {"allow": ["Bash(npm test)"]},
    "hooks": {
        "PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "echo pre"}]}],
        "PostToolUse": [
            {"matcher": "Write", "hooks": [{"type": "command", "command": "prettier --write"}]}
        ],
    },
}


def read(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def write(path, data, indent=2):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=indent) + "\n", encoding="utf-8")


def backups(path):
    return sorted(path.parent.glob(path.name + ".*.bak"))


def test_project_settings_path(tmp_path):
    assert project_settings(tmp_path) == tmp_path / ".claude" / "settings.json"


# --- project and global locations (#24) -----------------------------------------------------


@pytest.mark.parametrize(
    ("env", "expected"),
    [
        ({"USERPROFILE": "C:\\Users\\Ana María", "HOME": "/c/x"}, "C:\\Users\\Ana María"),
        ({"HOME": "/home/ana"}, "/home/ana"),
    ],
)
def test_global_settings_is_in_the_home_folder(env, expected):
    assert global_settings(env) == Path(expected) / ".claude" / "settings.json"


def test_global_settings_follows_claude_config_dir():
    env = {"USERPROFILE": "C:\\Users\\ana", "CLAUDE_CONFIG_DIR": "D:\\claude config"}
    assert global_settings(env) == Path("D:\\claude config") / "settings.json"


def test_windows_paths_with_spaces_and_accents(tmp_path):
    project = tmp_path / "Mis Proyectos" / "código"
    result = install(project_settings(project), command=HOOK_COMMAND)
    assert result.changed and installed_commands(read(project_settings(project)))


def test_the_hook_in_both_locations_is_reported(tmp_path):
    project, user = project_settings(tmp_path / "p"), tmp_path / "home" / "settings.json"
    assert "twice" not in install(user, command=HOOK_COMMAND, other=project).message
    message = install(project, command=HOOK_COMMAND, other=user).message
    assert f"also installed in {user}, so it runs twice" in message
    assert "twice" in install(project, command=HOOK_COMMAND, other=user).message  # no-op too


def test_cli_install_global(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path / "claude"))
    monkeypatch.chdir(tmp_path)
    assert cli.main(["install", "--global"]) == 0
    assert installed_commands(read(tmp_path / "claude" / "settings.json"))
    assert not project_settings(tmp_path).exists()
    capsys.readouterr()
    assert cli.main(["install", "--project"]) == 0
    assert "runs twice" in capsys.readouterr().out
    assert installed_commands(read(project_settings(tmp_path)))


def test_cli_project_and_global_cannot_be_combined(capsys):
    with pytest.raises(SystemExit):
        cli.main(["install", "--project", "--global"])


# --- the three cases required by the issue --------------------------------------------------


def test_no_settings_file(tmp_path):
    path = project_settings(tmp_path)
    result = install(path, command=HOOK_COMMAND)
    assert result.changed and result.backup is None
    stop = [{"hooks": [{"type": "command", "command": "zero-token-guard hook", "timeout": 30}]}]
    assert read(path) == {
        "hooks": {
            "PostToolUse": [hook_entry(HOOK_COMMAND)],
            "PreToolUse": [install_check_entry(HOOK_COMMAND)],
            "Stop": stop,
            "SubagentStop": stop,
        }
    }
    assert read(path)["hooks"]["PostToolUse"][0] == {
        "matcher": "Write|Edit|MultiEdit|NotebookEdit|Bash|PowerShell",
        "hooks": [{"type": "command", "command": "zero-token-guard hook", "timeout": 30}],
    }
    assert result.message.startswith("created ") and "zero-token-guard hook" in result.message


def test_a_file_with_other_hooks_keeps_them(tmp_path):
    path = project_settings(tmp_path)
    write(path, OTHER_SETTINGS)
    result = install(path, command=HOOK_COMMAND)
    data = read(path)
    assert data["permissions"] == OTHER_SETTINGS["permissions"]
    assert data["hooks"]["PreToolUse"] == [
        OTHER_SETTINGS["hooks"]["PreToolUse"][0],
        install_check_entry(HOOK_COMMAND),
    ]
    assert data["hooks"]["PostToolUse"] == [
        OTHER_SETTINGS["hooks"]["PostToolUse"][0],
        hook_entry(HOOK_COMMAND),
    ]
    assert result.backup is not None and read(result.backup) == OTHER_SETTINGS
    assert "backup of the previous file" in result.message


def test_already_installed_changes_nothing(tmp_path):
    path = project_settings(tmp_path)
    command = '"C:/tools/zero-token-guard.exe" hook'
    settings = {"hooks": {event: [entry] for event, entry in entries(command).items()}}
    write(path, settings)
    before = path.read_bytes()
    result = install(path, command=HOOK_COMMAND)
    assert not result.changed and result.message.startswith("already installed")
    assert path.read_bytes() == before and backups(path) == []


def test_running_install_twice_changes_nothing_the_second_time(tmp_path):
    path = project_settings(tmp_path)
    write(path, OTHER_SETTINGS)
    install(path, command=HOOK_COMMAND)
    after_first = path.read_bytes()
    second = install(path, command=HOOK_COMMAND)
    assert not second.changed
    assert path.read_bytes() == after_first
    assert len(backups(path)) == 1
    assert installed_commands(read(path)) == [HOOK_COMMAND]


# --- keeping the file safe ------------------------------------------------------------------


@pytest.mark.parametrize(
    ("content", "error"),
    [
        ("{ not json", "not valid JSON (line 1)"),
        ("[1, 2]", "expected a JSON object"),
        ('{"hooks": []}', '"hooks" is not an object'),
        ('{"hooks": {"PostToolUse": {}}}', '"hooks.PostToolUse" is not a list'),
    ],
)
def test_a_file_that_cannot_be_merged_is_left_untouched(tmp_path, content, error):
    path = project_settings(tmp_path)
    path.parent.mkdir(parents=True)
    path.write_text(content, encoding="utf-8")
    with pytest.raises(SettingsError, match=re.escape(error)):
        install(path, command=HOOK_COMMAND)
    assert path.read_text(encoding="utf-8") == content and backups(path) == []


def test_empty_file_and_bom_are_accepted(tmp_path):
    path = project_settings(tmp_path)
    path.parent.mkdir(parents=True)
    path.write_text("", encoding="utf-8")
    assert install(path, command=HOOK_COMMAND).changed
    path.write_text('\ufeff{"model": "sonnet"}', encoding="utf-8")
    install(path, command=HOOK_COMMAND)
    assert read(path)["model"] == "sonnet"


@pytest.mark.parametrize("bom", [b"", b"\xef\xbb\xbf"])
@pytest.mark.parametrize("newline", [b"\r\n", b"\n"])
def test_line_endings_and_byte_order_mark_are_kept(tmp_path, newline, bom):
    path = project_settings(tmp_path)
    path.parent.mkdir(parents=True)
    path.write_bytes(bom + b"{" + newline + b'  "model": "sonnet"' + newline + b"}" + newline)
    install(path, command=HOOK_COMMAND)
    content = path.read_bytes()
    assert content.startswith(bom + b"{" + newline) and content.endswith(b"}" + newline)
    assert content.count(newline) == content.count(b"\n")  # every line ends the same way
    assert read(path)["model"] == "sonnet"


def test_original_indentation_and_unicode_are_kept(tmp_path):
    path = project_settings(tmp_path)
    write(path, {"note": "configuración"}, indent=4)
    install(path, command=HOOK_COMMAND)
    text = path.read_text(encoding="utf-8")
    assert '\n    "note": "configuración",' in text and text.endswith("}\n")


@pytest.mark.parametrize(
    ("command", "ours"),
    [
        ("zero-token-guard hook", True),
        ('"C:/Users/me/venv/Scripts/zero-token-guard.exe" hook', True),
        ("/home/me/.local/bin/zero-token-guard hook", True),
        ("C:\\tools\\ZERO-TOKEN-GUARD.EXE hook", True),
        ("zero-token-guard scan", False),
        ("other-tool hook", False),
        ("echo zero-token-guard", False),
        (None, False),
    ],
)
def test_recognizes_our_command(command, ours):
    assert is_our_command(command) is ours


def test_command_is_short_when_on_the_path():
    assert hook_command(which=lambda name: "/usr/bin/zero-token-guard") == HOOK_COMMAND


@pytest.mark.parametrize("name", ["zero-token-guard.exe", "zero-token-guard"])
def test_command_uses_the_scripts_folder_when_not_on_the_path(tmp_path, name):
    (tmp_path / name).write_text("", encoding="utf-8")
    command = hook_command(which=lambda n: None, scripts_dir=str(tmp_path))
    assert command == f"{shell_path(tmp_path / name)} hook"
    assert is_our_command(command)


def test_command_falls_back_to_the_python_module(tmp_path):
    command = hook_command(
        which=lambda n: None, scripts_dir=str(tmp_path), python="C:/Py/python.exe"
    )
    assert command == "C:/Py/python.exe -m zero_token_guard hook"
    assert is_our_command(command)


# --- a command both Git Bash and PowerShell can run (#30) -----------------------------------


def no_short_names(path):
    return None


@pytest.mark.parametrize(
    ("path", "written"),
    [
        (
            "C:/Users/ana/venv/Scripts/zero-token-guard.exe",
            "C:/Users/ana/venv/Scripts/zero-token-guard.exe",
        ),
        ("C:/Users/José/venv/zero-token-guard.exe", "C:/Users/José/venv/zero-token-guard.exe"),
        ("/home/ana/.local/bin/zero-token-guard", "/home/ana/.local/bin/zero-token-guard"),
        # No short name: quoted, the last resort (works in Git Bash only).
        (
            "C:/Users/Juan Perez/venv/zero-token-guard.exe",
            '"C:/Users/Juan Perez/venv/zero-token-guard.exe"',
        ),
        ("C:/Tools (x86)/zero-token-guard.exe", '"C:/Tools (x86)/zero-token-guard.exe"'),
    ],
)
def test_paths_are_quoted_only_when_needed(path, written):
    assert shell_path(PurePosixPath(path), short_folder=no_short_names) == written


def test_a_path_with_spaces_uses_its_short_windows_form():
    def short(path):
        return "C:/Users/JUANPE~1/venv/zero-token-guard.exe"

    path = PurePosixPath("C:/Users/Juan Perez/venv/zero-token-guard.exe")
    assert shell_path(path, short_folder=short) == "C:/Users/JUANPE~1/venv/zero-token-guard.exe"
    assert is_our_command(f"{shell_path(path, short_folder=short)} hook")


@pytest.mark.skipif(sys.platform != "win32", reason="short names are a Windows feature")
def test_real_short_names_on_windows(tmp_path):
    exe = tmp_path / "Juan Perez" / "zero-token-guard.exe"
    exe.parent.mkdir()
    exe.write_text("", encoding="utf-8")
    written = shell_path(exe)
    # Volumes without short names (rare) fall back to quotes.
    assert written == f'"{exe.as_posix()}"' or (" " not in written and written.endswith(exe.name))


def test_a_long_command_comes_with_a_path_note(tmp_path):
    long = "C:/venv/Scripts/zero-token-guard.exe hook"
    message = install(project_settings(tmp_path), command=long).message
    assert "is not on your PATH" in message and "not in PowerShell" not in message
    quoted = '"C:/My Tools/zero-token-guard.exe" hook'
    message = install(project_settings(tmp_path / "q"), command=quoted).message
    assert "not in PowerShell" in message
    other = tmp_path / "other"
    assert "PATH" not in install(project_settings(other), command=HOOK_COMMAND).message


def test_matcher_covers_every_tool_that_changes_files():
    assert set(MATCHER.split("|")) == FILE_EDIT_TOOLS | SHELL_TOOLS


# --- an entry from an earlier version (#115) --------------------------------------------------

OLD_GROUP = hook_entry(HOOK_COMMAND) | {"matcher": "Write|Edit|MultiEdit|NotebookEdit"}


def test_install_updates_the_entry_of_an_earlier_version(tmp_path):
    path = project_settings(tmp_path)
    other = OTHER_SETTINGS["hooks"]["PostToolUse"][0]
    write(path, {"hooks": {"PostToolUse": [other, OLD_GROUP]}})
    result = install(path, command=HOOK_COMMAND)
    assert result.changed and "files changed by shell commands" in result.message
    assert read(path)["hooks"]["PostToolUse"] == [other, hook_entry(HOOK_COMMAND)]
    assert read(result.backup)["hooks"]["PostToolUse"] == [other, OLD_GROUP]
    assert read(path)["hooks"]["PreToolUse"] == [install_check_entry(HOOK_COMMAND)]
    assert not install(path, command=HOOK_COMMAND).changed


def test_install_adds_the_missing_entry_with_the_same_command(tmp_path):
    path = project_settings(tmp_path)
    command = "C:/tools/zero-token-guard.exe hook"
    write(path, {"hooks": {"PostToolUse": [hook_entry(command)]}})
    assert install(path, command=HOOK_COMMAND).changed
    hooks = read(path)["hooks"]
    assert hooks == {event: [entry] for event, entry in entries(command).items()}


@pytest.mark.parametrize("missing", ["PreToolUse", *STOP_EVENTS])
def test_install_adds_only_what_is_missing(tmp_path, missing):
    path = project_settings(tmp_path)
    install(path, command=HOOK_COMMAND)
    complete = read(path)
    data = read(path)
    del data["hooks"][missing]
    write(path, data)
    assert install(path, command=HOOK_COMMAND).changed
    assert read(path) == complete


def test_the_filters_of_the_install_check():
    """One rule per hook, for both shells (docs/hooks-notes.md, section 11)."""
    entry = install_check_entry(HOOK_COMMAND)
    assert set(entry["matcher"].split("|")) == SHELL_TOOLS
    rules = [hook["if"] for hook in entry["hooks"]]
    assert len(rules) == len(set(rules))
    for tool in ("Bash", "PowerShell"):
        patterns = [r[len(tool) + 1 : -1] for r in rules if r.startswith(f"{tool}(")]
        for program in "pip pip3 pipx npm npx pnpm pnpx yarn bun bunx uv uvx poetry".split():
            command = f"{program} add x"
            assert any(fnmatch.fnmatchcase(command, p) for p in patterns), program
        assert any(fnmatch.fnmatchcase("python -m pip install x", p) for p in patterns)
        for other in ("git status", "ls -la", "node app.js", "make build", "docker compose up"):
            assert not any(fnmatch.fnmatchcase(other, p) for p in patterns), other


@pytest.mark.parametrize(
    "group",
    [
        OLD_GROUP | {"matcher": "Write"},
        OLD_GROUP | {"hooks": [*OLD_GROUP["hooks"], {"type": "command", "command": "prettier"}]},
    ],
    ids=["a matcher the user chose", "a group with another hook"],
)
def test_install_keeps_what_the_user_edited(tmp_path, group):
    path = project_settings(tmp_path)
    others = {event: [entry] for event, entry in entries(HOOK_COMMAND).items()}
    write(path, {"hooks": others | {"PostToolUse": [group]}})
    assert not install(path, command=HOOK_COMMAND).changed
    assert read(path)["hooks"]["PostToolUse"] == [group]


# --- command line ---------------------------------------------------------------------------


def test_cli_install(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    assert cli.main(["install"]) == 0
    assert "before commands that install packages" in capsys.readouterr().out
    assert installed_commands(read(project_settings(tmp_path)))
    assert cli.main(["install"]) == 0
    assert "already installed" in capsys.readouterr().out


def test_cli_install_reports_a_broken_file(tmp_path, monkeypatch, capsys):
    path = project_settings(tmp_path)
    path.parent.mkdir(parents=True)
    path.write_text("{", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    assert cli.main(["install"]) == 1
    assert "not valid JSON" in capsys.readouterr().err


def test_backups_in_the_same_second_do_not_overwrite_each_other(tmp_path, monkeypatch):
    from zero_token_guard import install as module

    monkeypatch.setattr(module.time, "strftime", lambda fmt: "20261207-120000")
    path = project_settings(tmp_path)
    write(path, {"model": "sonnet"})
    first = module.SettingsFile.read(path).write({"model": "opus"})
    second = module.SettingsFile.read(path).write({"model": "haiku"})
    assert first is not None and second is not None
    assert first.name == "settings.json.20261207-120000.bak"
    assert second.name == "settings.json.20261207-120000-2.bak"
    assert read(first) == {"model": "sonnet"} and read(second) == {"model": "opus"}
