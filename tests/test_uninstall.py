"""`zero-token-guard uninstall` (issue #26)."""

import codecs
import json

import pytest

from zero_token_guard import cli
from zero_token_guard.install import (
    HOOK_COMMAND,
    SettingsError,
    hook_entry,
    install,
    installed_commands,
    project_settings,
    remove_our_hooks,
    uninstall,
)

OTHER_SETTINGS = {
    "permissions": {"allow": ["Bash(npm test)"]},
    "hooks": {
        "PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "echo pre"}]}],
        "PostToolUse": [
            {"matcher": "Write", "hooks": [{"type": "command", "command": "prettier --write"}]}
        ],
    },
}


def write(path, data, indent=2):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=indent) + "\n", encoding="utf-8")


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


# --- install then uninstall leaves the file as it was ---------------------------------------


@pytest.mark.parametrize(
    "settings",
    [
        OTHER_SETTINGS,
        {"model": "sonnet"},
        {"hooks": {"PreToolUse": OTHER_SETTINGS["hooks"]["PreToolUse"]}},
    ],
)
@pytest.mark.parametrize("indent", [2, 4])
def test_install_then_uninstall_gives_back_the_same_file(tmp_path, settings, indent):
    path = project_settings(tmp_path)
    write(path, settings, indent)
    before = path.read_bytes()
    assert install(path, command=HOOK_COMMAND).changed
    assert path.read_bytes() != before
    result = uninstall(path)
    assert result.changed and result.message.startswith(f"removed the hook from {path}")
    assert path.read_bytes() == before


def test_a_windows_file_comes_back_byte_for_byte(tmp_path):
    path = project_settings(tmp_path)
    path.parent.mkdir(parents=True)
    text = json.dumps(OTHER_SETTINGS, indent=2) + "\n"
    before = codecs.BOM_UTF8 + text.replace("\n", "\r\n").encode("utf-8")
    path.write_bytes(before)
    install(path, command=HOOK_COMMAND)
    uninstall(path)
    assert path.read_bytes() == before


def test_a_file_created_by_install_is_deleted_with_its_folder(tmp_path):
    path = project_settings(tmp_path)
    install(path, command=HOOK_COMMAND)
    result = uninstall(path)
    assert result.changed and "deleted" in result.message
    assert not path.exists() and not path.parent.exists()
    assert list(tmp_path.iterdir()) == []


def test_the_claude_folder_stays_when_it_holds_other_files(tmp_path):
    path = project_settings(tmp_path)
    install(path, command=HOOK_COMMAND)
    (path.parent / "settings.local.json").write_text("{}\n", encoding="utf-8")
    uninstall(path)
    assert not path.exists() and (path.parent / "settings.local.json").exists()


# --- only our hook is removed ---------------------------------------------------------------


def test_our_hook_inside_a_shared_group_keeps_the_other_hooks():
    other = {"type": "command", "command": "prettier --write"}
    ours = {"type": "command", "command": '"C:/venv/Scripts/zero-token-guard.exe" hook'}
    data = {"hooks": {"PostToolUse": [{"matcher": "Write|Edit", "hooks": [other, ours]}]}}
    assert remove_our_hooks(data) == 1
    assert data == {"hooks": {"PostToolUse": [{"matcher": "Write|Edit", "hooks": [other]}]}}


def test_every_copy_of_our_hook_is_removed():
    data = {
        "hooks": {
            "PostToolUse": [
                hook_entry(HOOK_COMMAND),
                hook_entry('"C:/Py/python.exe" -m zero_token_guard hook'),
            ]
        }
    }
    assert remove_our_hooks(data) == 2 and data == {}


def test_an_empty_group_that_is_not_ours_is_kept():
    data = {"hooks": {"PostToolUse": [{"matcher": "Write", "hooks": []}, hook_entry(HOOK_COMMAND)]}}
    assert remove_our_hooks(data) == 1
    assert data == {"hooks": {"PostToolUse": [{"matcher": "Write", "hooks": []}]}}


def test_a_backup_is_made_when_other_settings_remain(tmp_path):
    path = project_settings(tmp_path)
    write(path, OTHER_SETTINGS)
    install(path, command=HOOK_COMMAND)
    with_hook = read(path)
    result = uninstall(path)
    assert result.backup is not None and read(result.backup) == with_hook
    assert "backup of the previous file" in result.message


# --- nothing to remove ----------------------------------------------------------------------


def test_nothing_installed_is_a_no_op(tmp_path):
    path = project_settings(tmp_path)
    result = uninstall(path)
    assert not result.changed and result.message == f"not installed in {path}; nothing changed"
    assert not path.parent.exists()
    write(path, OTHER_SETTINGS)
    before = path.read_bytes()
    assert not uninstall(path).changed
    assert path.read_bytes() == before
    assert sorted(p.name for p in path.parent.iterdir()) == ["settings.json"]  # no backup


def test_a_broken_file_is_left_untouched(tmp_path):
    path = project_settings(tmp_path)
    path.parent.mkdir(parents=True)
    path.write_text("{ not json", encoding="utf-8")
    with pytest.raises(SettingsError, match="not valid JSON"):
        uninstall(path)
    assert path.read_text(encoding="utf-8") == "{ not json"


def test_the_other_location_is_mentioned(tmp_path):
    project, user = project_settings(tmp_path / "p"), tmp_path / "home" / "settings.json"
    install(project, command=HOOK_COMMAND)
    install(user, command=HOOK_COMMAND)
    assert f"still installed in {user}" in uninstall(project, other=user).message
    assert f"still installed in {user}" in uninstall(project, other=user).message  # no-op too


# --- command line ---------------------------------------------------------------------------


def test_cli_uninstall(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    assert cli.main(["install"]) == 0
    capsys.readouterr()
    assert cli.main(["uninstall"]) == 0
    assert "removed the hook" in capsys.readouterr().out
    assert not project_settings(tmp_path).exists()
    assert cli.main(["uninstall"]) == 0
    assert "nothing changed" in capsys.readouterr().out


def test_cli_uninstall_global(tmp_path, monkeypatch, capsys):
    user = tmp_path / "claude" / "settings.json"
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(user.parent))
    monkeypatch.chdir(tmp_path)
    write(user, {"model": "sonnet"})
    assert cli.main(["install", "--global"]) == 0
    assert cli.main(["uninstall", "--global"]) == 0
    assert read(user) == {"model": "sonnet"} and not installed_commands(read(user))


def test_cli_uninstall_reports_a_broken_file(tmp_path, monkeypatch, capsys):
    path = project_settings(tmp_path)
    path.parent.mkdir(parents=True)
    path.write_text("{", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    assert cli.main(["uninstall"]) == 1
    assert "not valid JSON" in capsys.readouterr().err
