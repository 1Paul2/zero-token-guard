"""The installer adds the security snippet to CLAUDE.md, and uninstall removes it (#32)."""

import codecs

import pytest

from zero_token_guard import cli
from zero_token_guard.claude_md import (
    END,
    START,
    add_snippet,
    block,
    global_claude_md,
    project_claude_md,
    remove_snippet,
)
from zero_token_guard.install import SettingsError, project_settings
from zero_token_guard.snippet import snippet

OWN = "# My project\n\nRun the tests with `pytest`.\n"


def text(path):
    return path.read_text(encoding="utf-8")


# --- the four cases required by the issue ---------------------------------------------------


def test_no_claude_md(tmp_path):
    path = tmp_path / "CLAUDE.md"
    assert add_snippet(path).startswith("created ")
    assert text(path) == f"{START}\n{snippet()}{END}\n"


def test_an_existing_claude_md_keeps_its_content(tmp_path):
    path = tmp_path / "CLAUDE.md"
    path.write_text(OWN, encoding="utf-8")
    assert add_snippet(path).startswith("added ")
    assert text(path) == OWN + "\n" + block()


def test_the_snippet_already_present(tmp_path):
    path = tmp_path / "CLAUDE.md"
    path.write_text(OWN, encoding="utf-8")
    add_snippet(path)
    before = path.read_bytes()
    assert "up to date" in add_snippet(path)
    assert path.read_bytes() == before and text(path).count(START) == 1


def test_an_old_snippet_is_updated_in_place(tmp_path):
    path = tmp_path / "CLAUDE.md"
    path.write_text(f"{OWN}\n{START}\nold rules\n{END}\n\n## More notes\n", encoding="utf-8")
    assert add_snippet(path).startswith("updated ")
    assert text(path) == f"{OWN}\n{block()}\n## More notes\n"


@pytest.mark.parametrize("original", [OWN, "", None])
def test_uninstall_gives_back_the_original_file(tmp_path, original):
    path = tmp_path / "CLAUDE.md"
    if original is not None:
        path.write_text(original, encoding="utf-8")
    add_snippet(path)
    remove_snippet(path)
    if original:
        assert text(path) == original
    else:
        assert not path.exists()  # it held nothing else


def test_uninstall_keeps_text_after_the_block(tmp_path):
    path = tmp_path / "CLAUDE.md"
    path.write_text(OWN, encoding="utf-8")
    add_snippet(path)
    path.write_text(text(path) + "\n## Added later\n", encoding="utf-8")
    remove_snippet(path)
    assert text(path) == OWN + "\n## Added later\n"


def test_uninstall_without_the_snippet_changes_nothing(tmp_path):
    path = tmp_path / "CLAUDE.md"
    assert "nothing changed" in remove_snippet(path) and not path.exists()
    path.write_text(OWN, encoding="utf-8")
    assert "nothing changed" in remove_snippet(path)
    assert text(path) == OWN


# --- keeping the file as it was -------------------------------------------------------------


@pytest.mark.parametrize("bom", [b"", codecs.BOM_UTF8], ids=["no-bom", "bom"])
def test_windows_line_endings_and_bom_round_trip(tmp_path, bom):
    path = tmp_path / "CLAUDE.md"
    original = bom + OWN.replace("\n", "\r\n").encode("utf-8")
    path.write_bytes(original)
    add_snippet(path)
    content = path.read_bytes()
    assert content.startswith(bom + b"# My project\r\n")
    assert content.count(b"\n") == content.count(b"\r\n")  # every line ends the same way
    remove_snippet(path)
    assert path.read_bytes() == original


@pytest.mark.parametrize(
    "broken",
    [f"{START}\nno end\n", f"no start\n{END}\n", f"{END}\n{START}\n", f"{START}{END}{START}{END}"],
)
def test_incomplete_markers_are_left_alone(tmp_path, broken):
    path = tmp_path / "CLAUDE.md"
    path.write_text(broken, encoding="utf-8")
    for change in (add_snippet, remove_snippet):
        with pytest.raises(SettingsError, match="not changed"):
            change(path)
    assert text(path) == broken


# --- where CLAUDE.md is ---------------------------------------------------------------------


def test_project_location(tmp_path):
    assert project_claude_md(tmp_path) == tmp_path / "CLAUDE.md"
    (tmp_path / ".claude").mkdir()
    (tmp_path / ".claude" / "CLAUDE.md").write_text(OWN, encoding="utf-8")
    assert project_claude_md(tmp_path) == tmp_path / ".claude" / "CLAUDE.md"
    (tmp_path / "CLAUDE.md").write_text(OWN, encoding="utf-8")
    assert project_claude_md(tmp_path) == tmp_path / "CLAUDE.md"


def test_global_location(tmp_path):
    env = {"CLAUDE_CONFIG_DIR": str(tmp_path / "claude")}
    assert global_claude_md(env) == tmp_path / "claude" / "CLAUDE.md"
    assert global_claude_md({"HOME": "/home/ana"}).as_posix() == "/home/ana/.claude/CLAUDE.md"


# --- command line ---------------------------------------------------------------------------


def test_cli_install_and_uninstall(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "CLAUDE.md").write_text(OWN, encoding="utf-8")
    assert cli.main(["install"]) == 0
    out = capsys.readouterr().out
    assert "added a PostToolUse hook" in out and "security rules for Claude" in out
    assert START in text(tmp_path / "CLAUDE.md")
    assert cli.main(["uninstall"]) == 0
    assert text(tmp_path / "CLAUDE.md") == OWN
    assert not project_settings(tmp_path).exists()


def test_cli_global(tmp_path, monkeypatch):
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path / "claude"))
    monkeypatch.chdir(tmp_path)
    assert cli.main(["install", "--global"]) == 0
    assert START in text(tmp_path / "claude" / "CLAUDE.md")
    assert not (tmp_path / "CLAUDE.md").exists()


def test_cli_no_claude_md(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert cli.main(["install", "--no-claude-md"]) == 0
    assert not (tmp_path / "CLAUDE.md").exists()
    (tmp_path / "CLAUDE.md").write_text(f"{START}\nkept\n{END}\n", encoding="utf-8")
    assert cli.main(["uninstall", "--no-claude-md"]) == 0
    assert "kept" in text(tmp_path / "CLAUDE.md")


def test_cli_git_hook_never_touches_claude_md(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    cli.main(["install", "--git-hook"])  # not a repository: fails, and CLAUDE.md stays out
    assert not (tmp_path / "CLAUDE.md").exists()


def test_cli_broken_markers(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "CLAUDE.md").write_text(f"{START}\n", encoding="utf-8")
    assert cli.main(["install"]) == 1
    assert "markers" in capsys.readouterr().err
