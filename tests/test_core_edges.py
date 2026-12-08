"""Edge cases of the core that the other tests do not reach (issue #34): where the cache
lives on each system, session files that cannot be written or are old, filtering of staged
content, and `python -m zero_token_guard`."""

import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from zero_token_guard import session
from zero_token_guard.filters import SNIFF_BYTES, FileFilter
from zero_token_guard.session import CACHE_DIR_ENV, MAX_SESSION_AGE, SessionMemory, cache_dir

# --- where the cache lives ------------------------------------------------------------------


@pytest.mark.parametrize(
    ("platform", "env", "expected"),
    [
        ("win32", {"LOCALAPPDATA": "C:/Users/ana/AppData/Local"},
         "C:/Users/ana/AppData/Local/zero-token-guard/Cache"),
        ("win32", {}, None),
        ("darwin", {"HOME": "/Users/ana"}, "/Users/ana/Library/Caches/zero-token-guard"),
        ("darwin", {}, None),
        ("linux", {"HOME": "/home/ana", "XDG_CACHE_HOME": "/tmp/xdg"}, "/tmp/xdg/zero-token-guard"),
        ("linux", {"HOME": "/home/ana"}, "/home/ana/.cache/zero-token-guard"),
        ("linux", {}, None),
        ("linux", {CACHE_DIR_ENV: "/srv/cache", "HOME": "/home/ana"}, "/srv/cache"),
    ],
)  # fmt: skip
def test_cache_folder_on_each_system(monkeypatch, platform, env, expected):
    monkeypatch.setattr(session.sys, "platform", platform)
    folder = cache_dir(env)
    assert (folder.as_posix() if folder else None) == expected


def test_no_cache_folder_means_no_session_memory(monkeypatch):
    monkeypatch.setattr(session.sys, "platform", "linux")
    assert SessionMemory.for_session("abc", env={}) is None  # no HOME: nowhere to keep it
    assert SessionMemory.for_session("   ", env={CACHE_DIR_ENV: "x"}) is None
    assert SessionMemory.for_session(42, env={CACHE_DIR_ENV: "x"}) is None


# --- session files --------------------------------------------------------------------------


def test_a_session_that_cannot_be_saved_is_ignored(tmp_path):
    blocker = tmp_path / "not-a-folder"
    blocker.write_text("", encoding="utf-8")
    memory = SessionMemory(blocker / "sessions" / "s.json")
    memory.counts["key"] = 1
    memory.save()  # the parent is a file: nothing is written, nothing is raised
    assert blocker.read_text(encoding="utf-8") == ""


def test_old_sessions_are_removed_when_saving(tmp_path):
    folder = tmp_path / "sessions"
    folder.mkdir()
    old, recent = folder / "old.json", folder / "recent.json"
    for path in (old, recent):
        path.write_text("{}", encoding="utf-8")
    past = time.time() - MAX_SESSION_AGE - 60
    os.utime(old, (past, past))
    SessionMemory(folder / "current.json").save()
    assert not old.exists() and recent.exists() and (folder / "current.json").exists()


@pytest.mark.parametrize("content", ["not json", "[]", '{"counts": {"a": "x", "b": 2}}'])
def test_a_broken_session_file_is_read_safely(tmp_path, content):
    path = tmp_path / "s.json"
    path.write_text(content, encoding="utf-8")
    assert SessionMemory(path).counts in ({}, {"b": 2})


# --- staged content (pre-commit check) ------------------------------------------------------


@pytest.mark.parametrize(
    ("rel", "data", "options", "expected"),
    [
        ("node_modules/lib/index.js", b"x", {}, "excluded folder"),
        ("logo.png", b"x", {}, "binary file type"),
        ("generated/api.py", b"x", {"ignore_patterns": ("generated/",)}, "ignored by config"),
        ("big.py", b"x" * 11, {"max_bytes": 10}, "file too large"),
        ("data.py", b"ab\x00cd", {}, "binary content"),
        ("late.py", b"a" * SNIFF_BYTES + b"\x00", {}, None),  # only the start is sniffed
        ("app.py", b"print('hi')\n", {}, None),
    ],
)
def test_staged_content_filter(tmp_path, rel, data, options, expected):
    path = tmp_path / rel
    assert FileFilter(root=tmp_path, **options).skip_reason_for_content(path, data) == expected


def test_a_path_outside_the_root_is_still_judged_by_its_own_parts(tmp_path):
    inside = tmp_path / "project"
    outside = tmp_path / "elsewhere" / "node_modules" / "x.js"
    assert FileFilter(root=inside).skip_reason_for_content(outside, b"x") == "excluded folder"


def test_an_unreadable_file_is_skipped(tmp_path, monkeypatch):
    path = tmp_path / "app.py"
    path.write_text("x = 1\n", encoding="utf-8")

    def refuse(self, *args, **kwargs):
        raise PermissionError("denied")

    monkeypatch.setattr(Path, "open", refuse)
    assert FileFilter(root=tmp_path).skip_reason(path) == "unreadable"


# --- python -m zero_token_guard -------------------------------------------------------------


def test_python_dash_m_runs_the_cli(tmp_path):
    result = subprocess.run(
        [sys.executable, "-m", "zero_token_guard", "--version"],
        capture_output=True,
        text=True,
        cwd=tmp_path,
        timeout=60,
    )
    assert result.returncode == 0 and "zero-token-guard" in result.stdout
