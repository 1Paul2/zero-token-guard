"""Which edited files are scanned (issue #7)."""

import sys
from pathlib import Path, PureWindowsPath

import pytest

from zero_token_guard.filters import SNIFF_BYTES, FileFilter
from zero_token_guard.hook import files_to_scan


def make(root: Path, rel: str, content: bytes = b"print('hi')\n") -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content)
    return path


def reason(root: Path, path: Path, **options) -> str | None:
    return FileFilter(root=root, **options).skip_reason(path)


# --- files that must be scanned -------------------------------------------------------------


@pytest.mark.parametrize(
    "rel",
    [
        "app.py",
        "src/app.py",
        "src/components/Button.tsx",
        "requirements.txt",
        "my folder/café/config.yaml",
        "icons/logo.svg",
        "src/builder/run.py",  # "builder" is not "build"
    ],
)
def test_source_files_are_scanned(tmp_path, rel):
    assert reason(tmp_path, make(tmp_path, rel)) is None


def test_project_inside_a_folder_named_build_is_still_scanned(tmp_path):
    root = tmp_path / "build" / "my-project"
    assert reason(root, make(root, "src/app.py")) is None


# --- skipped folders ------------------------------------------------------------------------


@pytest.mark.parametrize(
    "rel",
    [
        "node_modules/left-pad/index.js",
        ".git/config",
        "dist/bundle.js",
        "build/lib/app.py",
        "venv/lib/site.py",
        ".venv/Lib/site-packages/requests/api.py",
        "src/__pycache__/app.py",
        "Node_Modules/pkg/index.js",  # case does not matter
    ],
)
def test_excluded_folders(tmp_path, rel):
    assert reason(tmp_path, make(tmp_path, rel)) == "excluded folder"


def test_virtualenv_with_any_name_is_detected_by_pyvenv_cfg(tmp_path):
    make(tmp_path, "myenv/pyvenv.cfg", b"home = /usr/bin\n")
    path = make(tmp_path, "myenv/lib/python3.12/site.py")
    assert reason(tmp_path, path) == "virtual environment"


@pytest.mark.skipif(sys.platform != "win32", reason="backslash paths are Windows paths")
def test_windows_style_paths(tmp_path):
    path = make(tmp_path, "node_modules/pkg/index.js")
    windows_path = Path(str(PureWindowsPath(path)))
    assert "\\" in str(windows_path)
    assert reason(tmp_path, windows_path) == "excluded folder"
    assert reason(tmp_path, Path(str(PureWindowsPath(make(tmp_path, "src/app.py"))))) is None


# --- binary and large files -----------------------------------------------------------------


@pytest.mark.parametrize("name", ["logo.png", "photo.JPG", "archive.zip", "lib.dll", "a.pyc"])
def test_binary_extensions(tmp_path, name):
    assert reason(tmp_path, make(tmp_path, name)) == "binary file type"


def test_binary_content_without_known_extension(tmp_path):
    path = make(tmp_path, "data.bin2", b"\x89PNG\x00\x00\x00data")
    assert reason(tmp_path, path) == "binary content"


def test_only_the_first_kb_is_read_to_detect_binary(tmp_path):
    path = make(tmp_path, "late_nul.txt", b"a" * SNIFF_BYTES + b"\x00")
    assert reason(tmp_path, path) is None


def test_large_files_are_skipped_using_the_size_only(tmp_path, monkeypatch):
    path = make(tmp_path, "big.py", b"x = 1\n" * 200)

    def fail(*args, **kwargs):
        raise AssertionError("the file must not be opened")

    monkeypatch.setattr(Path, "open", fail)
    assert reason(tmp_path, path, max_bytes=100) == "file too large"


def test_size_limit_is_configurable(tmp_path):
    path = make(tmp_path, "app.py", b"x" * 500)
    assert reason(tmp_path, path, max_bytes=1000) is None
    assert reason(tmp_path, path, max_bytes=499) == "file too large"


def test_missing_file_and_folder(tmp_path):
    assert reason(tmp_path, tmp_path / "deleted.py") == "not a file"
    assert reason(tmp_path, tmp_path) == "not a file"


# --- ignore patterns from the config (#22) --------------------------------------------------


@pytest.mark.parametrize(
    ("pattern", "rel", "ignored"),
    [
        ("*.min.js", "static/app.min.js", True),
        ("*.min.js", "static/app.js", False),
        ("vendor", "vendor/lib/x.py", True),
        ("vendor", "src/vendor_utils.py", False),
        ("generated/*", "generated/deep/api.py", True),
        ("generated/*", "src/generated/api.py", False),
        ("docs/legacy/", "docs/legacy/old.md", True),
        ("docs/legacy/", "docs/current.md", False),
        ("src\\secret_tests\\*", "src/secret_tests/t.py", True),  # Windows-style pattern
        ("SRC/*.PY", "src/app.py", True),  # case-insensitive
    ],
)
def test_ignore_patterns(tmp_path, pattern, rel, ignored):
    expected = "ignored by config" if ignored else None
    assert reason(tmp_path, make(tmp_path, rel), ignore_patterns=(pattern,)) == expected


# --- integration with the hook --------------------------------------------------------------


def test_hook_only_returns_files_to_scan(tmp_path):
    def payload(path):
        return {
            "hook_event_name": "PostToolUse",
            "tool_name": "Write",
            "tool_input": {"file_path": str(path)},
        }

    env = {"CLAUDE_PROJECT_DIR": str(tmp_path)}
    source = make(tmp_path, "src/app.py")
    dependency = make(tmp_path, "node_modules/pkg/index.js")
    assert files_to_scan(payload(source), env) == [source]
    assert files_to_scan(payload(dependency), env) == []
