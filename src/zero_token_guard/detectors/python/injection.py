"""Rules for input that runs as code, as a query or as a command.

- ZTG-PY-001 SQL built with an f-string, `+`, `%` or `.format()` and passed to `execute`
  (also through a variable assigned in the same function).
- ZTG-PY-002 `eval` / `exec` on anything but a constant.
- ZTG-PY-003 `shell=True` (or `os.system` / `os.popen`) with a command that is not constant.
- ZTG-PY-005 `pickle` / `marshal` / `dill` loads, and `yaml.load` without a safe loader.
"""

from __future__ import annotations

import ast

from zero_token_guard.detectors.python.context import Context
from zero_token_guard.detectors.python.nodes import is_constant, keyword_value, name_of
from zero_token_guard.detectors.python.rule import python_rule

SQL_RULE = python_rule(
    "ZTG-PY-001",
    "SQL injection",
    "CWE-89",
    "A05",
    "use a parameterized query: execute(sql, params) with placeholders, never string building",
    "SQL_Injection_Prevention_Cheat_Sheet",
)
EVAL_RULE = python_rule(
    "ZTG-PY-002",
    "Code injection with eval/exec",
    "CWE-95",
    "A05",
    "parse the data instead (json.loads, ast.literal_eval) or map the input to allowed actions",
    "Injection_Prevention_Cheat_Sheet",
)
SHELL_RULE = python_rule(
    "ZTG-PY-003",
    "OS command injection",
    "CWE-78",
    "A05",
    "pass the command as a list without shell=True, e.g. subprocess.run(['ls', path])",
    "OS_Command_Injection_Defense_Cheat_Sheet",
)
DESERIALIZATION_RULE = python_rule(
    "ZTG-PY-005",
    "Unsafe deserialization",
    "CWE-502",
    "A08",
    "use json or yaml.safe_load for data you did not create; never unpickle untrusted data",
    "Deserialization_Cheat_Sheet",
)

SQL_METHODS = frozenset(
    {"execute", "executemany", "executescript", "mogrify", "raw", "read_sql", "read_sql_query"}
)
SQL_WRAPPERS = frozenset({"text", "sql", "SQL"})
SUBPROCESS_FUNCTIONS = frozenset({"run", "call", "check_call", "check_output", "Popen"})
SHELL_FUNCTIONS = frozenset({"system", "popen"})
UNSAFE_LOADERS = frozenset({"Loader", "UnsafeLoader", "FullLoader"})
PICKLE_MODULES = frozenset({"pickle", "cPickle", "_pickle", "dill", "marshal", "cloudpickle"})


def _is_constant_command(node: ast.AST) -> bool:
    """A command that cannot contain input: a constant string or a list of them."""
    if isinstance(node, ast.Constant):
        return True
    if isinstance(node, ast.List | ast.Tuple):
        return all(isinstance(item, ast.Constant) for item in node.elts)
    return False


def check_call(node: ast.Call, name: str, owner: str, context: Context) -> None:
    first = node.args[0] if node.args else None

    if name in SQL_METHODS and isinstance(node.func, ast.Attribute) and first is not None:
        query = first
        if isinstance(query, ast.Call) and name_of(query.func) in SQL_WRAPPERS and query.args:
            query = query.args[0]
        if context.builds_string(query):
            context.report(SQL_RULE, node)

    elif name in {"eval", "exec"} and isinstance(node.func, ast.Name) and first is not None:
        if not is_constant(first):
            context.report(EVAL_RULE, node)

    elif name in SUBPROCESS_FUNCTIONS and owner in {"subprocess", ""}:
        command = first if first is not None else keyword_value(node, "args")
        shell = keyword_value(node, "shell")
        if shell is not None and not is_constant(shell, False) and command is not None:
            if not _is_constant_command(command):
                context.report(SHELL_RULE, node)

    elif name in SHELL_FUNCTIONS and owner == "os" and first is not None:
        if not _is_constant_command(first):
            context.report(SHELL_RULE, node)

    if name in {"loads", "load", "Unpickler"} and owner in PICKLE_MODULES:
        context.report(DESERIALIZATION_RULE, node)
    elif name in {"unsafe_load", "unsafe_load_all"} and owner == "yaml":
        context.report(DESERIALIZATION_RULE, node)
    elif name in {"load", "load_all"} and owner == "yaml":
        # A custom loader cannot be judged, so only a missing or a known unsafe one counts.
        loader = keyword_value(node, "Loader") or (node.args[1] if len(node.args) > 1 else None)
        if loader is None or name_of(loader) in UNSAFE_LOADERS:
            context.report(DESERIALIZATION_RULE, node)
