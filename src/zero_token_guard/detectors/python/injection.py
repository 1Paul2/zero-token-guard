"""Rules for input that runs as code, as a query or as a command.

- ZTG-PY-001 SQL built with an f-string, `+`, `%` or `.format()` and passed to `execute`
  (also through a variable assigned in the same function).
- ZTG-PY-002 `eval` / `exec` on anything but a constant.
- ZTG-PY-003 `shell=True` (or `os.system`, `os.popen`, `asyncio.create_subprocess_shell`) with a
  command that is not constant.
- ZTG-PY-005 `pickle` / `marshal` / `dill` loads, and `yaml.load` without a safe loader.
- ZTG-PY-013 A template whose text has input (`render_template_string("<h1>" + name)`):
  Jinja2 and Mako run what is between `{{ }}`. The input must be a variable of the template.
- ZTG-PY-021 A regular expression written by the user (`re.search(request.args["q"], text)`): a
  short text can keep the server busy for minutes.
- ZTG-PY-035 An XML parser that reads external entities, so the XML can include `/etc/passwd`
  or call an internal address: lxml with `resolve_entities=True`, `no_network=False` or
  `load_dtd=True`, and `xml.sax` with `feature_external_ges` on. `xml.etree` does not read them.
- ZTG-PY-036 NoSQL injection: `$where` or `$function` built with values, or the JSON body of the
  request passed straight into a filter of pymongo (`find_one({"password": data["password"]})`),
  where `{"$ne": null}` matches every user. `str(...)` and models of pydantic are not reported.
"""

from __future__ import annotations

import ast
import re

from zero_token_guard.detectors.python.context import Context
from zero_token_guard.detectors.python.nodes import (
    is_constant,
    is_on,
    keyword_value,
    name_chain,
    name_of,
)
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

TEMPLATE_RULE = python_rule(
    "ZTG-PY-013",
    "Template injection",
    "CWE-1336",
    "A05",
    "keep the text of the template constant and pass the value as a variable: "
    "render_template_string('Hi {{ name }}', name=name)",
    "Injection_Prevention_Cheat_Sheet",
)

XML_RULE = python_rule(
    "ZTG-PY-035",
    "XML parser that reads external entities",
    "CWE-611",
    "A02",
    "keep the defaults of lxml (resolve_entities, no_network), or parse with defusedxml",
    "XML_External_Entity_Prevention_Cheat_Sheet",
)
#: Features of `xml.sax` that make the parser read files and addresses named in the XML.
EXTERNAL_FEATURES = frozenset({"feature_external_ges", "feature_external_pes"})

NOSQL_RULE = python_rule(
    "ZTG-PY-036",
    "NoSQL injection",
    "CWE-943",
    "A05",
    "use str(value) for each field, or check the body with a pydantic model",
    "NoSQL_Security_Cheat_Sheet",
)
#: Methods of pymongo and Motor whose first argument is a filter or a pipeline.
MONGO_METHODS = frozenset(
    {"find", "find_one", "find_one_and_update", "find_one_and_delete", "find_one_and_replace",
     "update_one", "update_many", "delete_one", "delete_many", "replace_one", "count_documents",
     "aggregate"}
)  # fmt: skip
#: Operators whose value MongoDB runs as JavaScript, and the keys of `$function` with code.
CODE_OPERATORS = frozenset({"$where", "$function", "$accumulator"})
CODE_KEYS = frozenset({"body", "init", "accumulate"})

REGEX_RULE = python_rule(
    "ZTG-PY-021",
    "Regular expression written by the user",
    "CWE-1333",
    "A05",
    "search the text with the operator in, or escape the value with re.escape first",
    "Denial_of_Service_Cheat_Sheet",
)

REGEX_FUNCTIONS = frozenset(
    {"compile", "search", "match", "fullmatch", "findall", "finditer", "split", "sub", "subn"}
)
SQL_METHODS = frozenset(
    {"execute", "executemany", "executescript", "mogrify", "raw", "read_sql", "read_sql_query"}
)
SQL_WRAPPERS = frozenset({"text", "sql", "SQL"})
#: Methods of asyncpg. Other clients have a `fetch` too, so the text must be a query.
ASYNCPG_METHODS = frozenset({"fetch", "fetchrow", "fetchval"})
SQL_START = re.compile(r"^\s*(?:SELECT|INSERT|UPDATE|DELETE|WITH|CALL)\b", re.IGNORECASE)
SUBPROCESS_FUNCTIONS = frozenset({"run", "call", "check_call", "check_output", "Popen"})
SHELL_FUNCTIONS = {
    "os": frozenset({"system", "popen"}),
    "asyncio": frozenset({"create_subprocess_shell"}),
}
UNSAFE_LOADERS = frozenset({"Loader", "UnsafeLoader", "FullLoader"})
PICKLE_MODULES = frozenset({"pickle", "cPickle", "_pickle", "dill", "marshal", "cloudpickle"})


#: Modules whose `Template(text)` runs code; the one of `string` only replaces names.
TEMPLATE_MODULES = frozenset({"jinja2", "mako"})


def _is_constant_command(node: ast.AST) -> bool:
    """A command that cannot contain input: a constant string or a list of them."""
    if isinstance(node, ast.Constant):
        return True
    if isinstance(node, ast.List | ast.Tuple):
        return all(isinstance(item, ast.Constant) for item in node.elts)
    return False


# Correccion - Poll: tambien las consultas de asyncpg y los comandos de asyncio
# Correccion - Poll: una consulta que llega entera de la entrada (o de un modelo de IA) se reporta
def check_call(node: ast.Call, name: str, owner: str, context: Context) -> None:
    first = node.args[0] if node.args else None

    if name in ASYNCPG_METHODS and isinstance(node.func, ast.Attribute) and first is not None:
        if context.builds_string(first) and SQL_START.match(context.constant_text(first)):
            context.report(SQL_RULE, node)
        elif context.from_request(first):  # the whole query: `await conn.fetch(answer)`
            context.report(SQL_RULE, node)

    elif name in SQL_METHODS and isinstance(node.func, ast.Attribute) and first is not None:
        query = first
        if isinstance(query, ast.Call) and name_of(query.func) in SQL_WRAPPERS and query.args:
            query = query.args[0]
        if context.builds_string(query) or context.from_request(query):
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

    elif name in SHELL_FUNCTIONS.get(owner, ()) and first is not None:
        if not _is_constant_command(first):
            context.report(SHELL_RULE, node)

    if name in MONGO_METHODS and isinstance(node.func, ast.Attribute) and first is not None:
        if _runs_values(first, context) or name != "aggregate" and _filter_of_body(first, context):
            context.report(NOSQL_RULE, node)

    if _reads_external_entities(node, name, owner, context):
        context.report(XML_RULE, node)

    if name in REGEX_FUNCTIONS and owner in {"re", "regex"}:
        if context.from_request(first or keyword_value(node, "pattern")):
            context.report(REGEX_RULE, node)

    text = _template_text(node, name, owner, context)
    if text is not None and (context.builds_string(text) or context.from_request(text)):
        context.report(TEMPLATE_RULE, node)

    if name in {"loads", "load", "Unpickler"} and owner in PICKLE_MODULES:
        context.report(DESERIALIZATION_RULE, node)
    elif name in {"unsafe_load", "unsafe_load_all"} and owner == "yaml":
        context.report(DESERIALIZATION_RULE, node)
    elif name in {"load", "load_all"} and owner == "yaml":
        # A custom loader cannot be judged, so only a missing or a known unsafe one counts.
        loader = keyword_value(node, "Loader") or (node.args[1] if len(node.args) > 1 else None)
        if loader is None or name_of(loader) in UNSAFE_LOADERS:
            context.report(DESERIALIZATION_RULE, node)


def _template_text(node: ast.Call, name: str, owner: str, context: Context) -> ast.expr | None:
    """The text of a template: `render_template_string(text)`, `jinja2.Template(text)`,
    `env.from_string(text)`; None for any other call."""
    templates = bool(context.modules & TEMPLATE_MODULES)
    if name == "from_string":
        known = templates or "flask" in context.modules
    elif name == "Template":
        known = owner in {"jinja2", "template"} or not owner and "string" not in context.modules
        known = known and templates
    else:
        known = name == "render_template_string"
    if not known:
        return None
    return (
        node.args[0] if node.args else keyword_value(node, "source") or keyword_value(node, "text")
    )


def _reads_external_entities(node: ast.Call, name: str, owner: str, context: Context) -> bool:
    """`etree.XMLParser(resolve_entities=True)`, `parser.setFeature(feature_external_ges, 1)`."""
    if name == "XMLParser" and owner in {"etree", ""} and "lxml" in context.modules:
        return (
            is_on(keyword_value(node, "resolve_entities"))
            or is_constant(keyword_value(node, "no_network"), False)
            or is_on(keyword_value(node, "load_dtd"))
        )
    if name == "setFeature" and len(node.args) == 2:
        return name_of(node.args[0]) in EXTERNAL_FEATURES and is_on(node.args[1])
    return False


def _runs_values(query: ast.AST, context: Context) -> bool:
    """`{"$where": f"this.name == '{name}'"}`, or `$function` whose `body` is not constant. A
    part of the query kept in a name (`stage = {...}`) counts too."""
    parts = list(ast.walk(query))
    for node in [*parts]:
        if isinstance(node, ast.Name):
            parts += [child for value in context.values_of(node.id) for child in ast.walk(value)]
    for node in parts:
        if not isinstance(node, ast.Dict):
            continue
        for key, value in zip(node.keys, node.values, strict=True):
            if not is_constant(key) or key.value not in CODE_OPERATORS:
                continue
            if isinstance(value, ast.Dict):
                parts = [v for k, v in zip(value.keys, value.values, strict=True)
                         if is_constant(k) and k.value in CODE_KEYS]  # fmt: skip
            else:
                parts = [value]
            if any(not context.is_static(part) for part in parts):
                return True
    return False


def _filter_of_body(query: ast.AST, context: Context) -> bool:
    """The JSON body, or a dict with a field that comes straight from it."""
    if _from_json(query, context):
        return True
    if not isinstance(query, ast.Dict):
        return False
    return any(
        _from_json(value, context)
        for key, value in zip(query.keys, query.values, strict=True)
        if not (is_constant(key) and str(key.value).startswith("$"))
    )


def _from_json(node: ast.AST, context: Context, depth: int = 0) -> bool:
    """`request.json`, `request.get_json()["email"]`, `(await request.json()).get("email")`,
    or a name that holds one. Text of a form or of the URL cannot hold an object."""
    if depth > 4:
        return False
    if isinstance(node, ast.Await | ast.Subscript):
        return _from_json(node.value, context, depth + 1)
    if isinstance(node, ast.Call) and name_of(node.func) == "get":
        return isinstance(node.func, ast.Attribute) and _from_json(
            node.func.value, context, depth + 1
        )
    if isinstance(node, ast.Name):
        values = context.values_of(node.id)
        return any(_from_json(value, context, depth + 1) for value in values)
    names = name_chain(node)
    return "request" in names and bool({"json", "get_json"} & set(names[names.index("request") :]))
