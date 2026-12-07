"""Commit email check (issue #29)."""

import io
import shutil
import subprocess

import pytest

from fakes import PERSONAL_EMAIL
from zero_token_guard.commit_email import (
    BLOCK,
    OK,
    SKIP,
    WARN,
    check_commit_email,
    has_github_remote,
    is_allowed,
    warning,
)
from zero_token_guard.config import Config
from zero_token_guard.privacy import mask
from zero_token_guard.scan import EXIT_CLEAN, EXIT_FINDINGS, run_scan

NOREPLY = "12345+someone@users.noreply.github.com"
PUBLIC = "contact@example.com"

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")


def git(root, *args):
    subprocess.run(["git", *args], cwd=root, check=True, capture_output=True)


@pytest.fixture
def repo(tmp_path):
    """A repository with a GitHub remote, whose commits would publish PERSONAL_EMAIL."""
    git(tmp_path, "init", "-q")
    git(tmp_path, "config", "user.name", "Test")
    git(tmp_path, "config", "user.email", PERSONAL_EMAIL)
    git(tmp_path, "remote", "add", "origin", "https://github.com/someone/project.git")
    return tmp_path


def check(repo, **settings):
    return check_commit_email(repo, Config(**settings))


# --- the three cases required by the issue --------------------------------------------------


def test_a_personal_address_gets_a_warning(repo):
    result = check(repo)
    assert result.status == WARN
    lines = result.message.splitlines()
    assert len(lines) <= 3
    assert PERSONAL_EMAIL not in result.message and mask(PERSONAL_EMAIL) in lines[0]
    assert "https://github.com/settings/emails" in result.message
    assert "git config user.email" in result.message
    assert '"Keep my email addresses private"' in result.message
    assert '"Block command line pushes that expose my email"' in result.message


def test_a_noreply_address_is_fine(repo):
    git(repo, "config", "user.email", NOREPLY)
    assert check(repo).status == OK


@pytest.mark.parametrize("allow", [(PUBLIC,), ("example.com",), ("CONTACT@Example.com",)])
def test_an_allowed_address_is_fine(repo, allow):
    git(repo, "config", "user.email", PUBLIC)
    assert check(repo, commit_email_allow=allow).status == OK


# --- when the check applies -----------------------------------------------------------------


def test_no_github_remote_means_nothing_is_published_there(repo):
    git(repo, "remote", "set-url", "origin", "https://gitlab.com/someone/project.git")
    assert check(repo).status == SKIP
    git(repo, "remote", "remove", "origin")
    assert check(repo).status == SKIP


@pytest.mark.parametrize(
    ("url", "github"),
    [
        ("https://github.com/someone/project.git", True),
        ("git@github.com:someone/project.git", True),
        ("ssh://git@ssh.github.com:443/someone/project.git", True),
        ("https://notgithub.com/someone/project.git", False),
        ("https://github.com.evil.example/x.git", False),
        ("https://gitlab.com/github.com/x.git", False),
        ("https://someone:token@github.com:443/x.git", True),
        ("git@gitlab.com:github.com/x.git", False),
    ],
)
def test_github_remotes(repo, url, github):
    git(repo, "remote", "set-url", "origin", url)
    assert has_github_remote(repo) is github


def test_mode_off_skips_the_check(repo):
    assert check(repo, commit_email_mode="off").status == SKIP


def test_mode_block(repo):
    result = check(repo, commit_email_mode="block")
    assert result.status == BLOCK and "commit blocked" in result.message


def test_the_environment_overrides_git_config(repo, monkeypatch):
    git(repo, "config", "user.email", NOREPLY)
    monkeypatch.setenv("GIT_COMMITTER_EMAIL", PERSONAL_EMAIL)
    assert check(repo).status == WARN  # the committer email is published too


def test_is_allowed_needs_a_whole_domain():
    assert is_allowed("me@mail.example.com", ["mail.example.com"])
    assert not is_allowed("me@badexample.com", ["example.com"])


def test_warning_is_three_lines():
    assert len(warning(PERSONAL_EMAIL, blocked=True).splitlines()) == 3


# --- in the pre-commit scan (scan --staged) -------------------------------------------------


def scan_staged(repo, config):
    (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
    git(repo, "add", "app.py")
    out, err = io.StringIO(), io.StringIO()
    code = run_scan([], staged=True, out=out, err=err, cwd=repo, env={}, config=config)
    return code, out.getvalue(), err.getvalue()


def test_a_warning_never_blocks_the_commit(repo):
    code, out, err = scan_staged(repo, Config())
    assert code == EXIT_CLEAN and "no problems found" in out
    assert "your commits will publish" in err


def test_block_mode_stops_the_commit(repo):
    code, out, err = scan_staged(repo, Config(commit_email_mode="block"))
    assert code == EXIT_FINDINGS and out == "" and "commit blocked" in err


def test_a_noreply_address_adds_nothing_to_the_scan(repo):
    git(repo, "config", "user.email", NOREPLY)
    assert scan_staged(repo, Config()) == (EXIT_CLEAN, "zero-token-guard: no problems found\n", "")


def test_a_plain_scan_does_not_check_the_email(repo):
    (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
    err = io.StringIO()
    run_scan([], out=io.StringIO(), err=err, cwd=repo, env={}, config=Config())
    assert err.getvalue() == ""
