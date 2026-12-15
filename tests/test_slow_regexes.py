"""Regular expressions of the code that can block the program (#221)."""

import subprocess
import sys
import time
from pathlib import Path

import pytest

from zero_token_guard.detectors import JavaScriptRulesDetector, PythonRulesDetector, SourceFile
from zero_token_guard.detectors.common.regexes import is_slow

SLOW = [
    r"^(a+)+$",
    r"^(\w+\s?)*$",
    r"^(a*)*$",
    r"(a|a)*$",
    r"^(a|aa)+$",
    r"(.*,)*x",
    r"^(?:\s*\w+\s*)*;",
    r"^(\d+|\w+)*!",
    r"^(?:a?b?)*$",
    r"^(a{1,3})*$",
    r"^(a{2,90})+$",
    r"^(?P<name>[\w.-]+)+@x",
    r"^(?:[\x61-\x63]|b)+$",
    r"^(?:[\w-.]|a)+$",
    r"^[\w][\w'-]*([ \w][\w'-]+)*$",  # found in a public project
]
FAST = [
    r"(a+)+",  # it matches right away, so nothing else is tried
    r"^(\w+\s)*$",
    r"^(a|b)*$",
    r"^[\w.]+@\w+\.\w+$",
    r"^\s+|\s+$",
    r"^(?:[a-z]+-)*[a-z]+$",
    r"^(\d{1,3}\.){3}\d{1,3}$",
    r"^([^,]*,)*$",
    r"<br>(\s*<br>\s*)+",
    r"^#([0-9a-f]{3}){1,2}$",
    r"a*a*b",
    r"^(?:[\x61-\x63]|d)+$",
    r"^(?:[\w-.]|:)+$",
]
#: The reader does not know them, so it gives no answer.
UNKNOWN = [
    r"^(?:(?!x)\w+)+$",
    r"^(a+)+\1$",
    r"^(?>a+)+$",
    r"^(a++)+$",
    r"^(a+",
    r"^(a+))+$",
    r"[",
    r"^([^]a]+)+$",
    r"^([[:alpha:]]+)+$",
    "^(" + "a?" * 400 + ")+$",
    "(" * 2000 + "a+",
]


@pytest.mark.parametrize("pattern", SLOW)
def test_slow(pattern):
    assert is_slow(pattern)


@pytest.mark.parametrize("pattern", FAST + UNKNOWN)
def test_not_reported(pattern):
    assert not is_slow(pattern)


def test_options():
    assert not is_slow(r"^([a-z]+[A-Z]?)*$".replace("+", ""))
    assert not is_slow(r"^(?:a|A)*$")
    assert is_slow(r"^(?:a|A)*$", ignore_case=True)
    assert not is_slow(r"(a+)+")
    assert is_slow(r"(a+)+", whole=True)


def test_slow_expressions_really_block():
    """Run in another process, which is stopped after two seconds."""
    for pattern, text in ((SLOW[0], "a" * 40 + "!"), (SLOW[1], "a" * 60 + "!")):
        code = f"import re; re.search({pattern!r}, {text!r})"
        with pytest.raises(subprocess.TimeoutExpired):
            subprocess.run([sys.executable, "-I", "-c", code], timeout=2, check=False)


def test_the_check_itself_is_fast():
    start = time.perf_counter()
    for pattern in (
        "^(" + "|".join(f"a{n}b*" for n in range(50)) + ")+$",
        "^(?:" + r"\w*" * 60 + ")$",
        "^(" + r"[\w-]?" * 100 + ")+$",
    ):
        is_slow(pattern)
    assert time.perf_counter() - start < 1


# --- Python -----------------------------------------------------------------------------------


def python(body, start=""):
    code = (
        f"import re\nfrom flask import request\n{start}\ndef view():\n    q = request.args['q']\n"
    )
    code += "".join(f"    {line}\n" for line in body.splitlines())
    return [f.rule_id for f in PythonRulesDetector().scan(SourceFile(Path("app.py"), code))]


WORDS = "WORDS = re.compile(r'^(\\w+\\s?)*$')"


@pytest.mark.parametrize(
    ("body", "start"),
    [
        (r"return re.match(r'^(a+)+$', request.args['q'])", ""),
        (r"return re.sub(r'^(a+)+$', '', q)", ""),
        (r"return re.fullmatch('(a+)+', q)", ""),
        (r"return re.search('^(a|A)+$', q, re.IGNORECASE)", ""),
        ("return WORDS.match(q)", WORDS),
        ("return re.search(TEXT, q)", "TEXT = '^(a+)+$'"),
        ("return re.compile('^(a+)+$').search(q)", ""),
    ],
)
def test_python(body, start):
    assert python(body, start) == ["ZTG-PY-054"]


@pytest.mark.parametrize(
    "body",
    [
        "return WORDS.match(NAME)",
        "return WORDS.match(q[:100])",
        "if len(q) > 100:\n    return None\nreturn WORDS.match(q)",
        r"return re.match(r'^\w+$', q)",
        "return other.match(q)",
        "return q.split('a')",
        "return re.match('^ (a+)+ $', q, re.VERBOSE)",
    ],
)
def test_python_not_reported(body):
    assert python(body, WORDS) == []


# --- JavaScript -------------------------------------------------------------------------------


def js(body):
    code = f"app.post('/', (req, res) => {{\n  const {{ name }} = req.body;\n  {body}\n}});"
    return [f.rule_id for f in JavaScriptRulesDetector().scan(SourceFile(Path("app.js"), code))]


@pytest.mark.parametrize(
    "body",
    [
        r"if (/^(\w+\s?)*$/.test(req.body.name)) ok();",
        r"const found = /^(\w+\s?)*$/.exec(name);",
        r"const found = name.match(/^(\w+\s?)*$/);",
        r"const clean = req.body.name.replace(/^(a|A)+$/i, '');",
        "const WORDS = /^(a+)+$/;\n  if (WORDS.test(name)) ok();",
        "const WORDS = /^(a+)+$/;\n  const found = name.match(WORDS);",
    ],
)
def test_js(body):
    assert js(body) == ["ZTG-JS-053"]


@pytest.mark.parametrize(
    "body",
    [
        r"if (/^\w+$/.test(name)) ok();",
        "if (/^(a+)+$/.test(file)) ok();",
        "if (/^(a+)+$/.test(name.slice(0, 50))) ok();",
        "if (name.length < 50 && /^(a+)+$/.test(name)) ok();",
        "show(/^(a+)+$/);",
    ],
)
def test_js_not_reported(body):
    assert js(body) == []
