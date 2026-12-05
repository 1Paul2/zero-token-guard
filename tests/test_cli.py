import subprocess
import sys

import pytest

from zero_token_guard import __version__
from zero_token_guard.cli import main


def test_version_flag_prints_version(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert capsys.readouterr().out.strip() == f"zero-token-guard {__version__}"


def test_no_arguments_prints_help_and_exits_cleanly(capsys):
    assert main([]) == 0
    assert "usage: zero-token-guard" in capsys.readouterr().out


def test_module_entry_point():
    result = subprocess.run(
        [sys.executable, "-m", "zero_token_guard", "--version"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0
    assert __version__ in result.stdout
