"""Scripts without an extension, such as `bin/deploy`, are read by the `#!` line (#199)."""

from pathlib import Path

import pytest

from zero_token_guard.detectors import SourceFile, default_detectors

COMMAND_PY = "os.system('rm -rf ' + sys.argv[1])\n"
COMMAND_JS = 'require("child_process").exec("ls " + process.argv[2]);\n'


def ids(name, text):
    source = SourceFile(Path(name), text)
    return [
        finding.rule_id
        for detector in default_detectors()
        if detector.handles(source.path)
        for finding in detector.scan(source)
    ]


@pytest.mark.parametrize(
    ("first_line", "body", "rule"),
    [
        ("#!/usr/bin/env python3", f"import os, sys\n{COMMAND_PY}", "ZTG-PY-003"),
        ("#!/usr/bin/python", f"import os, sys\n{COMMAND_PY}", "ZTG-PY-003"),
        ("#!/usr/bin/env python3.12", f"import os, sys\n{COMMAND_PY}", "ZTG-PY-003"),
        ("#!/usr/bin/env node", COMMAND_JS, "ZTG-JS-003"),
        ("#!/usr/bin/env -S deno run", COMMAND_JS, "ZTG-JS-003"),
        ("#!/usr/bin/env bun", COMMAND_JS, "ZTG-JS-003"),
    ],
)
def test_scripts_are_read_by_their_first_line(first_line, body, rule):
    assert rule in ids("bin/deploy", f"{first_line}\n{body}")


@pytest.mark.parametrize(
    ("name", "text"),
    [
        ("LICENSE", f"MIT License\n\n{COMMAND_PY}{COMMAND_JS}"),
        ("Makefile", f"build:\n\t{COMMAND_JS}"),
        ("bin/run", f"#!/bin/sh\n# {COMMAND_JS}"),
        ("bin/run", f"#!/usr/bin/env ruby\n{COMMAND_JS}"),
    ],
)
def test_other_files_without_an_extension_are_not_read_as_code(name, text):
    assert not [rule for rule in ids(name, text) if rule.startswith(("ZTG-PY", "ZTG-JS"))]


def test_a_python_script_is_not_read_as_javascript():
    text = "#!/usr/bin/env python3\nimport os, sys\n" + COMMAND_PY
    assert ids("bin/deploy", text) == ["ZTG-PY-003"]
