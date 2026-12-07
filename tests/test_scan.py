"""`zero-token-guard scan` (issue #27): files, folders and staged content."""

import io
import shutil
import subprocess

import pytest

from zero_token_guard import cli
from zero_token_guard.config import CONFIG_NAME
from zero_token_guard.scan import EXIT_CLEAN, EXIT_ERROR, EXIT_FINDINGS, run_scan

EVAL = "eval(user_input)\n"
PHONE = 'phone = "+506 8765 4321"\n'  # medium severity


def make(root, files):
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")


def scan(root, *paths, **kwargs):
    out, err = io.StringIO(), io.StringIO()
    code = run_scan(list(paths), out=out, err=err, cwd=root, env={}, **kwargs)
    return code, out.getvalue(), err.getvalue()


# --- files and folders ----------------------------------------------------------------------


def test_clean_folder(tmp_path):
    make(tmp_path, {"app.py": "print('hi')\n"})
    assert scan(tmp_path) == (EXIT_CLEAN, "zero-token-guard: no problems found\n", "")


def test_a_file_with_a_problem(tmp_path):
    make(tmp_path, {"app.py": EVAL, "other.py": EVAL})
    code, out, _ = scan(tmp_path, "app.py")
    assert code == EXIT_FINDINGS
    assert out.splitlines() == [
        "zero-token-guard found 1 problem:",
        "app.py:1  [high] ZTG-PY-002 Code injection with eval/exec (CWE-95)  "
        "parse the data instead (json.loads, ast.literal_eval) or map the input to allowed "
        "actions",
    ]


def test_a_folder_is_scanned_recursively_with_the_file_filter(tmp_path):
    make(
        tmp_path,
        {
            "src/a.py": EVAL,
            "src/deep/b.py": EVAL,
            "node_modules/lib/c.js": "eval(x)\n",
            ".venv/lib/d.py": EVAL,
            "logo.png": "eval(x)",
        },
    )
    code, out, _ = scan(tmp_path, "src", "node_modules")
    assert code == EXIT_FINDINGS
    assert [line.split("  ")[0] for line in out.splitlines()[1:]] == [
        "src/a.py:1",
        "src/deep/b.py:1",
    ]


def test_every_finding_is_listed_and_repeated(tmp_path):
    make(tmp_path, {"app.py": EVAL * 8})
    for _ in range(3):  # no session memory: same result every time
        code, out, _ = scan(tmp_path)
        assert code == EXIT_FINDINGS
        assert len(out.splitlines()) == 9 and "more" not in out


def test_min_severity(tmp_path):
    make(tmp_path, {"contacts.py": PHONE})
    assert scan(tmp_path)[0] == EXIT_CLEAN
    code, out, _ = scan(tmp_path, min_severity=cli_severity("medium"))
    assert code == EXIT_FINDINGS and "[medium] ZTG-PII-007" in out


def cli_severity(name):
    from zero_token_guard.findings import Severity

    return Severity.parse(name)


def test_config_file_applies(tmp_path):
    make(tmp_path, {"gen/a.py": EVAL, "app.py": PHONE, CONFIG_NAME: 'ignore = ["gen/"]\n'})
    assert scan(tmp_path)[0] == EXIT_CLEAN
    make(tmp_path, {CONFIG_NAME: 'ignore = ["gen/"]\nmin_severity = "medium"\n'})
    code, out, _ = scan(tmp_path)
    assert code == EXIT_FINDINGS and "contacts" not in out and "app.py:1" in out


def test_broken_config_warns_on_stderr(tmp_path):
    make(tmp_path, {"app.py": "x = 1\n", CONFIG_NAME: "nope = [\n"})
    code, _, err = scan(tmp_path)
    assert code == EXIT_CLEAN and "not valid TOML" in err


def test_missing_path_is_an_error(tmp_path):
    code, out, err = scan(tmp_path, "missing.py")
    assert (code, out) == (EXIT_ERROR, "")
    assert err.startswith("zero-token-guard: ") and "missing.py: no such file or folder" in err


# --- staged content -------------------------------------------------------------------------

needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")


def git(root, *args):
    subprocess.run(
        ["git", "-c", "user.name=Test", "-c", "user.email=test@example.com", *args],
        cwd=root,
        check=True,
        capture_output=True,
    )


@pytest.fixture
def repo(tmp_path):
    git(tmp_path, "init", "-q")
    return tmp_path


@needs_git
def test_staged_scans_the_staged_version_not_the_working_file(repo):
    make(repo, {"app.py": EVAL})
    git(repo, "add", "app.py")
    make(repo, {"app.py": "x = 1\n"})  # fixed on disk, but the bad version is staged
    code, out, _ = scan(repo, staged=True)
    assert code == EXIT_FINDINGS and "app.py:1" in out


@needs_git
def test_unstaged_problems_are_not_part_of_the_commit(repo):
    make(repo, {"app.py": "x = 1\n"})
    git(repo, "add", "app.py")
    make(repo, {"app.py": EVAL, "untracked.py": EVAL})
    assert scan(repo, staged=True)[0] == EXIT_CLEAN


@needs_git
def test_deleted_and_renamed_files(repo):
    make(repo, {"old.py": EVAL, "keep.py": "x = 1\n"})
    git(repo, "add", ".")
    git(repo, "commit", "-q", "-m", "start")
    git(repo, "rm", "-q", "old.py")
    git(repo, "mv", "keep.py", "renamed.py")
    assert scan(repo, staged=True)[0] == EXIT_CLEAN
    make(repo, {"renamed.py": EVAL})
    git(repo, "add", "renamed.py")
    assert scan(repo, staged=True)[0] == EXIT_FINDINGS


@needs_git
def test_staged_from_a_subfolder_uses_the_repository_root(repo):
    make(repo, {"src/app.py": EVAL})
    git(repo, "add", ".")
    code, out, _ = scan(repo / "src", staged=True)
    assert code == EXIT_FINDINGS and "src/app.py:1" in out


@needs_git
def test_staged_respects_the_file_filter(repo):
    make(repo, {"node_modules/x/a.js": "eval(x)\n", "big.py": EVAL + "#" * 2_000_000})
    git(repo, "add", "-f", ".")
    assert scan(repo, staged=True)[0] == EXIT_CLEAN


@needs_git
def test_staged_outside_a_repository_is_an_error(tmp_path):
    code, _, err = scan(tmp_path, staged=True)
    assert code == EXIT_ERROR and err.startswith("zero-token-guard: ")


@needs_git
def test_staged_with_paths_is_an_error(repo):
    code, _, err = scan(repo, "app.py", staged=True)
    assert code == EXIT_ERROR and "--staged" in err


# --- command line ---------------------------------------------------------------------------


def test_cli_scan(tmp_path, monkeypatch, capsys):
    make(tmp_path, {"app.py": EVAL, "contacts.py": PHONE})
    monkeypatch.chdir(tmp_path)
    assert cli.main(["scan"]) == EXIT_FINDINGS
    assert "ZTG-PII-007" not in capsys.readouterr().out
    assert cli.main(["scan", "--min-severity", "medium", "contacts.py"]) == EXIT_FINDINGS
    assert "ZTG-PII-007" in capsys.readouterr().out


def test_cli_rejects_a_bad_severity(capsys):
    with pytest.raises(SystemExit) as exit_info:
        cli.main(["scan", "--min-severity", "urgent"])
    assert exit_info.value.code == EXIT_ERROR


def test_names_with_accents_reach_a_pipe_as_utf8(tmp_path):
    """Git Bash, the VS Code terminal and the git hook read the output through a pipe and
    expect UTF-8. Python 3.11 to 3.14 on Windows would write the ANSI code page instead."""
    import os
    import sys

    make(tmp_path, {"módulo/café.py": EVAL})
    env = {**os.environ, "PYTHONUTF8": "0"}  # the default before Python 3.15
    env.pop("PYTHONIOENCODING", None)
    completed = subprocess.run(
        [sys.executable, "-m", "zero_token_guard", "scan"],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        timeout=120,
    )
    assert completed.returncode == EXIT_FINDINGS
    assert "módulo/café.py:1".encode() in completed.stdout


@needs_git
def test_staged_file_with_a_byte_order_mark(repo):
    import codecs

    (repo / "app.py").write_bytes(codecs.BOM_UTF8 + EVAL.encode())
    git(repo, "add", "app.py")
    code, out, _ = scan(repo, staged=True)
    assert code == EXIT_FINDINGS and "app.py:1" in out
