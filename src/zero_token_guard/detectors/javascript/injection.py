"""Rules for input that runs as code or as a command.

- ZTG-JS-001 `eval(...)` / `new Function(...)` on anything but a string literal.
- ZTG-JS-003 A shell command built with values: `child_process` `exec`/`execSync` with a
  template string or `+`; `spawn`, `execFile` or `execa` with `shell: true`, or that start
  `sh -c`, `cmd /c` or `powershell -Command`; and raw text in `Bun.$`.
- ZTG-JS-030 An XML parser that reads external entities: libxmljs with `noent: true`, so the XML
  can include `/etc/passwd` or call an internal address.
- ZTG-JS-050 A filter of an LDAP search (ldapjs, ldapts) built with input: `*` or
  `)(uid=admin` changes who is found (#213).
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from zero_token_guard.detectors.common.views import (
    Views,
    call_arguments,
    first_argument_end,
    split_values,
)
from zero_token_guard.detectors.javascript.checks import guarded_values
from zero_token_guard.detectors.javascript.imports import module_calls
from zero_token_guard.detectors.javascript.request import (
    carries_input,
    direct_input,
    input_names,
)
from zero_token_guard.detectors.javascript.rule import js_rule
from zero_token_guard.detectors.javascript.values import (
    built_string,
    is_constant_value,
    top_level_code,
)
from zero_token_guard.rules import Rule

EVAL_RULE = js_rule(
    "ZTG-JS-001",
    "Code injection with eval/Function",
    "CWE-95",
    "A05",
    "parse data with JSON.parse or map the input to allowed functions; never run strings",
    "Injection_Prevention_Cheat_Sheet",
)
EXEC_RULE = js_rule(
    "ZTG-JS-003",
    "OS command injection",
    "CWE-78",
    "A05",
    "pass the values in an array of arguments to execFile or spawn, without a shell",
    "OS_Command_Injection_Defense_Cheat_Sheet",
)

EVAL_CALL = re.compile(r"(?<![\w$.])(?:eval|new\s+Function)\s*\(")
#: Functions that always start a shell, and those that start a program (and a shell if asked).
SHELL_FUNCTIONS = frozenset({"exec", "execSync"})
PROGRAM_FUNCTIONS = {
    "child_process": frozenset({"spawn", "spawnSync", "execFile", "execFileSync"}),
    "execa": frozenset({"execa", "execaSync"}),
}
#: `shell: true` or `shell: '/bin/bash'`. `shell: process.platform === 'win32'` is the usual way
#: to start `npm` on Windows, so it does not count.
SHELL_ON = re.compile(r"\bshell\s*:\s*(?:true\b|['\"`])")
#: Programs that run the text they get, and the option that comes before that text.
SHELL_PROGRAM = re.compile(
    r"(?:.*[/\\])?(?:(?:ba|z|da|k)?sh|cmd|powershell|pwsh)(?:\.exe)?", re.IGNORECASE
)
SHELL_OPTION = re.compile(r"-[a-z]*c|/[ck]|-command", re.IGNORECASE)
#: A variable or one of its fields. Names in capitals are constants.
VARIABLE = re.compile(r"(?![A-Z0-9_]+$)[A-Za-z_$][\w$]*(?:\s*\??\.\s*[A-Za-z_$][\w$]*)*")
WORDS_OF_THE_LANGUAGE = frozenset({"true", "false", "null", "undefined"})
#: Text that Bun's shell does not escape: `{ raw: name }` inside `$`...``.
BUN_RAW = re.compile(r"\$\{\s*\{\s*raw\s*:(?!\s*[\"'])")


# Correccion - Poll: tambien se revisan spawn, execFile y execa cuando abren una terminal, y Bun.$
XML_RULE = js_rule(
    "ZTG-JS-030",
    "XML parser that reads external entities",
    "CWE-611",
    "A02",
    "remove noent: true; libxmljs does not read external entities by default",
    "XML_External_Entity_Prevention_Cheat_Sheet",
)
LDAP_RULE = js_rule(
    "ZTG-JS-050",
    "LDAP injection",
    "CWE-90",
    "A05",
    "build the filter with the classes of ldapjs: new EqualityFilter({ attribute, value })",
    "LDAP_Injection_Prevention_Cheat_Sheet",
)
LDAP_FILE = re.compile(r"""['"](?:ldapjs|ldapts|ldapjs-client|@ldapjs/[\w-]+)['"]""")
#: `{ filter: `(uid=${name})` }` and `{ scope: 'sub', filter }`, the options of a search.
LDAP_FILTER = re.compile(r"(?<![\w$.])filter\s*(?::\s*|(?=[,}]))")
#: `const filter = new EqualityFilter({ ... })`, which escapes the value.
FILTER_OBJECT = re.compile(r"\b(?:const|let|var)\s+([\w$]+)\s*=\s*new\s+[\w$.]*Filter\b")
#: libxmljs and libxmljs2 read external entities only with `noent: true`.
XML_PARSE = re.compile(r"\bparseXml(?:String|Async)?\s*\(|\bSaxParser\b|\bfromXml\b")
NOENT = re.compile(r"(?<![\w$.])noent\s*:\s*true\b")


def find(views: Views) -> Iterator[tuple[Rule, int]]:
    if XML_PARSE.search(views.code):
        for match in NOENT.finditer(views.code):
            yield XML_RULE, match.start()
    if LDAP_FILE.search(views.text):
        yield from _ldap_filters(views)
    for match in EVAL_CALL.finditer(views.code):
        if not is_constant_value(views, match.end(), ")"):
            yield EVAL_RULE, match.start()

    for call in module_calls(views, "child_process", SHELL_FUNCTIONS):
        span = call_arguments(views, call.end())
        whole = span is not None and direct_input(views, span[0], first_argument_end(views, *span))
        if built_string(views, call.end()) or whole:
            yield EXEC_RULE, call.start()
    for module, functions in PROGRAM_FUNCTIONS.items():
        for call in module_calls(views, module, functions):
            span = call_arguments(views, call.end())
            if span and _runs_values_in_a_shell(views, *span):
                yield EXEC_RULE, call.start()

    for token in views.tokens:
        if token.kind == "template" and views.code.endswith("$", 0, token.start):
            if BUN_RAW.search(views.text, token.start, token.end):
                yield EXEC_RULE, token.start


def _ldap_filters(views: Views) -> Iterator[tuple[Rule, int]]:
    """A filter built with input. A value passed through a function (`escape(name)`) is taken to
    be safe."""
    names = input_names(views) - set(FILTER_OBJECT.findall(views.code))
    for match in LDAP_FILTER.finditer(views.code):
        end = match.end()
        if ":" in match.group():
            end = first_argument_end(views, end, len(views.code))
        code = top_level_code(views, match.start(), end)
        if carries_input(code, names, guarded_values(views)):
            yield LDAP_RULE, match.start()


def _runs_values_in_a_shell(views: Views, start: int, end: int) -> bool:
    """`spawn("ls " + dir, { shell: true })`, `spawn("sh", ["-c", "ls " + dir])`."""
    arguments = split_values(views, start, end)
    if not arguments:
        return False
    command = arguments[0]
    items = _items(views, *arguments[1]) if len(arguments) > 1 else []
    if len(arguments) > 1 and SHELL_ON.search(views.code, arguments[1][0], end):
        return built_string(views, command[0]) or any(_is_value(views, *item) for item in items)
    if not SHELL_PROGRAM.fullmatch(_text(views, *command)):
        return False
    return any(
        SHELL_OPTION.fullmatch(_text(views, *option)) and built_string(views, text[0])
        for option, text in zip(items, items[1:], strict=False)
    )


def _items(views: Views, start: int, end: int) -> list[tuple[int, int]]:
    """The items of an array written in the code; none for anything else."""
    array = views.code[start:end].rstrip()
    if not (array.startswith("[") and array.endswith("]")):
        return []
    return split_values(views, start + 1, start + len(array) - 1)


def _text(views: Views, start: int, end: int) -> str:
    """The text between the quotes; empty for a value that is not a text."""
    value = views.text[start:end].strip()
    return value[1:-1] if len(value) > 1 and value[0] in "'\"`" and value[-1] == value[0] else ""


def _is_value(views: Views, start: int, end: int) -> bool:
    """A variable, or a text built with one."""
    code = views.code[start:end].strip()
    return built_string(views, start) or (
        VARIABLE.fullmatch(code) is not None and code not in WORDS_OF_THE_LANGUAGE
    )
