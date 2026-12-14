"""The code of Jupyter notebooks (#156)."""

import json
from pathlib import Path

import pytest

import fakes
from conftest import FakeOsv, FakeRegistry
from zero_token_guard.detectors import (
    PackagesDetector,
    PythonRulesDetector,
    SecretsDetector,
    SourceFile,
    VulnerabilitiesDetector,
)
from zero_token_guard.detectors.notebooks import cells, install_commands, python_of
from zero_token_guard.detectors.packages.osv import VulnerabilityCache
from zero_token_guard.detectors.packages.registry import PackageCache, PackageInfo

NOW = 1_800_000_000.0


def code_cell(*lines, outputs=()):
    return {
        "cell_type": "code",
        "execution_count": None,
        "metadata": {},
        "outputs": list(outputs),
        "source": list(lines),
    }


def notebook(*cell_list):
    """A notebook laid out as Jupyter saves it: one line of source per line of the file."""
    data = {"cells": list(cell_list), "metadata": {}, "nbformat": 4, "nbformat_minor": 5}
    return json.dumps(data, indent=1, ensure_ascii=False) + "\n"


def line_of(text, needle):
    return next(n for n, line in enumerate(text.splitlines(), 1) if needle in line)


def scan(text, name="analysis.ipynb"):
    findings = PythonRulesDetector().scan(SourceFile(Path(name), text))
    return [(f.rule_id, f.line) for f in findings]


def test_a_cell_with_command_injection():
    text = notebook(
        {"cell_type": "markdown", "metadata": {}, "source": ["# Files\n"]},
        code_cell("import os\n", "def listing(folder):\n", "    os.system('ls ' + folder)\n"),
    )
    [finding] = PythonRulesDetector().scan(SourceFile(Path("files.ipynb"), text))
    assert (finding.rule_id, finding.line) == ("ZTG-PY-003", line_of(text, "os.system"))
    assert finding.message.endswith("(cell 2, line 3)")
    assert finding.file == Path("files.ipynb")


def test_values_are_followed_from_one_cell_to_another():
    text = notebook(
        code_cell("expression = input('Formula: ')\n"),
        code_cell("result = eval(expression)\n", "result"),
    )
    assert scan(text) == [("ZTG-PY-002", line_of(text, "eval("))]


def test_shell_and_magic_lines_are_not_python():
    text = notebook(
        code_cell(
            "%matplotlib inline\n",
            "!pip install pandas\n",
            "files = !ls\n",
            "import os\n",
            "for name in os.listdir('.'):\n",
            "    !echo $name\n",
            "    print(name)\n",
        ),
        code_cell("%%bash\n", 'eval "$CMD"\n'),
        code_cell("%%time\n", "name = input()\n", "eval(name)\n"),
    )
    assert scan(text) == [("ZTG-PY-002", line_of(text, "eval(name)"))]


def test_a_shell_command_on_several_lines():
    text = notebook(code_cell("!pip install \\\n", "    pandas\n", "eval(input())\n"))
    assert scan(text) == [("ZTG-PY-002", line_of(text, "eval(input())"))]


def test_a_compact_notebook_points_to_the_source_line():
    data = {"cells": [code_cell("import os\n", "os.system('ls ' + input())\n")], "nbformat": 4}
    text = json.dumps(data)  # one line
    assert scan(text) == [("ZTG-PY-003", 1)]


def test_a_safe_notebook():
    text = notebook(
        code_cell("import os\n", "def listing(folder):\n", "    return os.listdir(folder)\n")
    )
    assert scan(text) == []


@pytest.mark.parametrize(
    "text", ["", "{", "[]", '{"cells": 3}', '{"cells": [{"cell_type": "code", "source": 3}]}']
)
def test_broken_notebooks(text):
    assert scan(text) == []


def test_a_cell_that_is_not_valid_python_keeps_the_others():
    text = notebook(code_cell("def broken(:\n"), code_cell("eval(input())\n"))
    assert scan(text) == [("ZTG-PY-002", line_of(text, "eval(input())"))]


def test_markdown_and_raw_cells_are_not_code():
    text = notebook(
        {"cell_type": "markdown", "metadata": {}, "source": ["eval(input())\n"]},
        {"cell_type": "raw", "metadata": {}, "source": ["eval(input())\n"]},
    )
    assert scan(text) == []


def test_the_joined_code_and_its_origins():
    text = notebook(code_cell("a = 1\n", "!ls\n"), code_cell("b = 2"))
    code, origins = python_of(text)
    assert code == "a = 1\npass\nb = 2\n"
    assert [(o.cell, o.line) for o in origins] == [(1, 1), (1, 2), (2, 1)]
    assert [o.file_line for o in origins] == [
        line_of(text, '"a = 1'),
        line_of(text, '"!ls'),
        line_of(text, '"b = 2'),
    ]
    assert [cell.kind for cell in cells(text)] == ["code", "code"]


# --- secrets in saved outputs -------------------------------------------------------------------


def test_a_token_printed_in_an_output():
    output = {"output_type": "stream", "name": "stdout", "text": [f"token: {fakes.GITHUB_PAT}\n"]}
    text = notebook(code_cell("print(token)\n", outputs=[output]))
    findings = SecretsDetector().scan(SourceFile(Path("run.ipynb"), text))
    assert [f.line for f in findings] == [line_of(text, "token: ")]
    assert fakes.GITHUB_PAT not in findings[0].message


# --- !pip install -------------------------------------------------------------------------------


def test_install_commands():
    text = notebook(
        code_cell("!pip install requests==2.19.0 flask\n", "%pip install -q rich\n"),
        code_cell("!npm install left-pad\n", "!ls -la\n", "%matplotlib inline\n"),
    )
    assert [command for command, _ in install_commands(text)] == [
        "pip install requests==2.19.0 flask",
        "pip install -q rich",
        "npm install left-pad",
        "ls -la",
    ]


def test_a_notebook_that_installs_a_package_that_does_not_exist():
    text = notebook(code_cell("!pip install flask-secure-sessions-helper\n", "import flask\n"))
    registry = FakeRegistry({("pypi", "flask-secure-sessions-helper"): PackageInfo(exists=False)})
    detector = PackagesDetector(registry=registry, cache=PackageCache(None), clock=lambda: NOW)
    assert detector.handles(Path("setup.ipynb"))
    found = detector.scan(SourceFile(Path("setup.ipynb"), text))
    assert [(f.rule_id, f.line) for f in found] == [("ZTG-PKG-001", line_of(text, "!pip"))]


def test_a_notebook_that_installs_a_vulnerable_version():
    text = notebook(code_cell("%pip install jinja2==2.10\n"))
    database = FakeOsv({("pypi", "jinja2", "2.10"): ("GHSA-462w-v97r-4m45",)})
    detector = VulnerabilitiesDetector(
        database=database, cache=VulnerabilityCache(None), clock=lambda: NOW
    )
    assert detector.handles(Path("setup.ipynb"))
    found = detector.scan(SourceFile(Path("setup.ipynb"), text))
    assert [(f.rule_id, f.line) for f in found] == [("ZTG-PKG-004", line_of(text, "%pip"))]


def test_an_install_from_a_private_index_is_not_looked_up():
    text = notebook(code_cell("!pip install --index-url https://pypi.corp.example/simple tool\n"))
    registry = FakeRegistry({})
    detector = PackagesDetector(registry=registry, cache=PackageCache(None), clock=lambda: NOW)
    assert detector.scan(SourceFile(Path("setup.ipynb"), text)) == []
    assert registry.asked == []
