"""What is known about the code around each node, and where each value comes from.

Input from the request is followed through variables of the same function, f-strings,
`os.path.join` and `/`; any other call (`secure_filename`, `basename`) counts as a check, and
so does a condition on the value (`checks.py`). The answer of an AI model counts as input too:
whoever writes part of the prompt can choose it (#146). So do the arguments of the functions that
a model can call, such as the tools of an MCP server (#207).
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

from zero_token_guard.detectors.common.files import for_development
from zero_token_guard.detectors.python.checks import checked_names, dotted
from zero_token_guard.detectors.python.nodes import is_constant, name_chain, name_of
from zero_token_guard.findings import Finding
from zero_token_guard.rules import Rule

#: Parts of the web request that the client controls (Flask, Django, FastAPI, Starlette...).
REQUEST_INPUTS = frozenset(
    {
        "args", "form", "values", "files", "json", "data", "get_json", "get_data", "cookies",
        "GET", "POST", "FILES", "COOKIES", "body", "query_params", "path_params",
        "match_info", "query",
    }
)  # fmt: skip
#: Calls that keep what they get in their result: a path or URL built from input is still
#: input. Any other call (`secure_filename`, `basename`, `int`, a lookup) is taken to check it.
KEEPING_CALLS = frozenset(
    {
        "join", "Path", "PurePath", "PosixPath", "WindowsPath", "joinpath", "str", "format",
        "abspath", "normpath", "realpath", "resolve", "expanduser", "get", "getlist",
        "get_json", "strip", "lower", "urljoin", "with_name", "with_suffix",
    }
)  # fmt: skip
#: A URL whose scheme and host are written in the code: only the path can change.
FIXED_HOST = re.compile(r"^[a-z][a-z0-9+.\-]*://[^/{}]+/", re.IGNORECASE)
#: How deep `name = <expr>` assignments are followed when looking for string building.
MAX_DEPTH = 3
#: Calls and fields that give the text written by an AI model, in the chain of names of a value
#: (`llm.invoke().content`): OpenAI, Anthropic, Google, LangChain, Ollama and LiteLLM.
MODEL_ANSWER = re.compile(
    r"\b(?:completions|responses)\.a?(?:create|parse)\(\)|\bmessages\.(?:create|stream)\(\)"
    r"|\bgenerate_content(?:_async)?\(\)|\boutput_text$|\bchoices\.(?:message\.content|text)$"
    r"|(?:^|\.)\w*(?:llm|chat|chain|agent)\w*\.a?(?:invoke|predict|run|call)\(\)"
    r"|\.a?invoke\(\)\.content$|\bollama\.a?(?:chat|generate)\(\)|\blitellm\.a?completion\(\)",
    re.IGNORECASE,
)


def _reads_request(node: ast.AST) -> bool:
    """`request.args["f"]`, `request.files["doc"].filename`, `self.request.GET.get("f")`."""
    names = name_chain(node)
    if "request" not in names:
        return False
    return any(name in REQUEST_INPUTS for name in names[names.index("request") + 1 :])


def _call_chain(node: ast.AST) -> str:
    """`llm.invoke(q).content` -> "llm.invoke().content"; `resp.choices[0].message.content` ->
    "resp.choices.message.content"."""
    parts: list[str] = []
    while True:
        if isinstance(node, ast.Await):
            node = node.value
        elif isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        elif isinstance(node, ast.Subscript):
            node = node.value
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            parts.append(node.func.attr + "()")
            node = node.func.value
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            parts.append(node.func.id + "()")
            break
        elif isinstance(node, ast.Name):
            parts.append(node.id)
            break
        else:
            break
    return ".".join(reversed(parts))


def is_model_answer(node: ast.AST) -> bool:
    """The text written by an AI model: `llm.invoke(question).content`,
    `client.chat.completions.create(...)`, `model.generate_content(prompt).text`."""
    if not isinstance(node, ast.Attribute | ast.Subscript | ast.Call | ast.Await):
        return False
    return MODEL_ANSWER.search(_call_chain(node)) is not None


def _pieces(node: ast.AST) -> list[ast.AST]:
    """The parts of a text that is put together, in order: `"https://" + host + path`,
    `f"{base}/{page}"`, `"{}/{}".format(base, page)`."""
    if isinstance(node, ast.JoinedStr):
        return [p.value if isinstance(p, ast.FormattedValue) else p for p in node.values]
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return [*_pieces(node.left), *_pieces(node.right)]
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
        values = node.right.elts if isinstance(node.right, ast.Tuple) else [node.right]
        return _filled(node.left, "%s", values)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
        if node.func.attr == "format":
            return _filled(node.func.value, "{}", node.args)
    return [node]


def _filled(template: ast.AST, mark: str, values: list[ast.expr]) -> list[ast.AST]:
    if not isinstance(template, ast.Constant) or not isinstance(template.value, str):
        return [template]
    parts: list[ast.AST] = []
    for index, text in enumerate(template.value.split(mark)):
        parts += [ast.Constant(text), *values[index : index + 1]]
    return parts


class Scope:
    """Every value assigned to each name in one function (or the module), in any branch."""

    def __init__(self, inputs: set[str] | None = None, function: ast.AST | None = None) -> None:
        self.assigned: dict[str, list[ast.expr]] = {}
        #: The function itself, or None for the module.
        self.function = function
        #: Names that the function checks (`checks.py`), or None when nobody asked yet.
        self.checked: set[str] | None = None
        #: Each parameter and its type.
        self.parameters: dict[str, ast.expr | None] = {}
        if isinstance(function, ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda):
            every = [a for a in ast.walk(function.args) if isinstance(a, ast.arg)]
            self.parameters = {a.arg: a.annotation for a in every}
        #: Parameters that come from the request, and fields of them that are safe (`routes.py`).
        self.inputs = inputs or set()
        #: The ones among them that an AI model writes (`tool_parameters`).
        self.tool_inputs: set[str] = set()
        self.safe_fields: set[str] = set()

    def add(self, name: str, value: ast.expr) -> None:
        self.assigned.setdefault(name, []).append(value)


class Context:
    """What is known at the current node: the variables, the classes around it and the file."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.findings: list[Finding] = []
        self.scopes = [Scope()]
        #: Every node of the file.
        self.nodes: list[ast.AST] = []
        self._called: set[str] | None = None
        #: Names of the modules that the file imports (`flask`, `jinja2`).
        self.modules: set[str] = set()
        #: Classes that the file defines (`class Body(BaseModel)`).
        self.class_definitions: dict[str, ast.ClassDef] = {}
        #: Names of the classes around the current node (`class TestingConfig`).
        self.classes: list[str] = []
        #: The functions of the file, by name, to follow input into them (#132).
        self.functions: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {}
        #: Parameters of those functions that get input in a call, and the first caller.
        self.helper_inputs: dict[int, set[str]] = {}
        self.callers: dict[int, str] = {}
        #: While a function is checked again: its name and the name of its caller.
        self.helper: tuple[str, str] | None = None

    def values_of(self, name: str) -> list[ast.expr]:
        """Every value assigned to `name`: in this function or, if it is not a name of the
        function, in the module (`TABLE = "users"`)."""
        scope = self.scopes[-1]
        if name in scope.assigned or name in scope.parameters:
            return scope.assigned.get(name, [])
        return self.scopes[0].assigned.get(name, [])

    # --- string building ---

    # Correccion - Poll: una constante del modulo ya no cuenta como un valor desconocido
    def is_static(self, node: ast.AST, depth: int = 0) -> bool:
        """True if `node` is made only of constants, so it cannot carry input."""
        if depth > MAX_DEPTH:
            return False
        if isinstance(node, ast.Constant):
            return True
        if isinstance(node, ast.JoinedStr):
            return all(
                self.is_static(part.value, depth + 1)
                for part in node.values
                if isinstance(part, ast.FormattedValue)
            )
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add | ast.Mod):
            return self.is_static(node.left, depth + 1) and self.is_static(node.right, depth + 1)
        if isinstance(node, ast.Tuple | ast.List):
            return all(self.is_static(item, depth + 1) for item in node.elts)
        if isinstance(node, ast.IfExp):  # "AND active = 1" if only_active else ""
            return self.is_static(node.body, depth + 1) and self.is_static(node.orelse, depth + 1)
        if isinstance(node, ast.Name):
            values = self.values_of(node.id)
            return bool(values) and all(self.is_static(v, depth + 1) for v in values)
        return False

    def builds_string(self, node: ast.AST, depth: int = 0) -> bool:
        """True if `node` builds a string with values that may come from input."""
        if depth > MAX_DEPTH or self.is_static(node):
            return False
        if isinstance(node, ast.JoinedStr):
            return any(isinstance(part, ast.FormattedValue) for part in node.values)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            return any(
                is_constant(p) and isinstance(p.value, str) or self.builds_string(p, depth + 1)
                for p in (node.left, node.right)
            )
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
            return isinstance(node.left, ast.Constant) and isinstance(node.left.value, str)
        if isinstance(node, ast.Call) and name_of(node.func) == "format":
            receiver = node.func.value if isinstance(node.func, ast.Attribute) else None
            return isinstance(receiver, ast.Constant) and bool(node.args or node.keywords)
        if isinstance(node, ast.Name):
            values = self.scopes[-1].assigned.get(node.id, [])
            return any(self.builds_string(value, depth + 1) for value in values)
        return False

    def constant_text(self, node: ast.AST, depth: int = 0) -> str:
        """The text written in the code of a string that also has values:
        `"<b>" + name + "</b>"` -> `<b> </b>`."""
        if depth > MAX_DEPTH:
            return ""
        parts: list[ast.AST] = []
        if isinstance(node, ast.Constant):
            return node.value if isinstance(node.value, str) else ""
        if isinstance(node, ast.JoinedStr):
            return " ".join(p.value for p in node.values if isinstance(p, ast.Constant))
        if isinstance(node, ast.BinOp):
            parts = [node.left, node.right]
        elif isinstance(node, ast.IfExp):
            parts = [node.body, node.orelse]
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if node.func.attr in {"format", "join"}:
                parts = [node.func.value, *node.args]
        elif isinstance(node, ast.Name):
            parts = list(self.scopes[-1].assigned.get(node.id, []))
        return " ".join(self.constant_text(part, depth + 1) for part in parts)

    # --- input from the web request ---

    def _is_checked(self, node: ast.AST) -> bool:
        """The function compares the value with a list, or passes it to a function that checks
        it, before it uses it."""
        name = dotted(node) if isinstance(node, ast.Name | ast.Attribute) else ""
        scope = self.scopes[-1]
        if name and scope.checked is None:  # most functions never get here
            scope.checked = checked_names(scope.function)
        return bool(name) and (name in (scope.checked or ()) or name in scope.safe_fields)

    # Correccion - Poll: un valor que la funcion ya reviso no cuenta como entrada
    # Correccion - Poll: los campos que se leen con corchetes tambien son entrada (#207)
    def from_request(self, node: ast.AST | None, depth: int = 0) -> bool:
        """True if `node` carries a value the client controls: part of the request
        (`request.args["f"]`, `request.files["doc"].filename`), a route parameter, or a
        variable assigned from one. A path or URL built from it keeps it; any other call is
        taken to check it."""
        if node is None or depth > MAX_DEPTH or self._is_checked(node):
            return False
        if isinstance(node, ast.Name):
            scope = self.scopes[-1]
            return node.id in scope.inputs or any(
                self.from_request(value, depth + 1) for value in scope.assigned.get(node.id, [])
            )
        if isinstance(node, ast.Attribute | ast.Subscript | ast.Call):
            if _reads_request(node) or is_model_answer(node):
                return True
        if isinstance(node, ast.Await):  # `await client.messages.create(...)`
            return self.from_request(node.value, depth + 1)
        # `upload.filename` and `arguments["path"]`, where the first name is input
        if isinstance(node, ast.Attribute | ast.Subscript):
            return self.from_request(node.value, depth + 1)
        if isinstance(node, ast.Call):
            if name_of(node.func) not in KEEPING_CALLS:
                return False
            parts = [*node.args, *(k.value for k in node.keywords)]
            if isinstance(node.func, ast.Attribute):
                parts.append(node.func.value)
            return any(self.from_request(part, depth + 1) for part in parts)
        if isinstance(node, ast.JoinedStr):
            return any(
                self.from_request(part.value, depth + 1)
                for part in node.values
                if isinstance(part, ast.FormattedValue)
            )
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add | ast.Div | ast.Mod):
            return self.from_request(node.left, depth + 1) or self.from_request(
                node.right, depth + 1
            )
        if isinstance(node, ast.IfExp):
            return self.from_request(node.body, depth + 1) or self.from_request(
                node.orelse, depth + 1
            )
        if isinstance(node, ast.BoolOp):  # `request.args.get("next") or "/"`
            return any(self.from_request(value, depth + 1) for value in node.values)
        return False

    def text_start(self, node: ast.AST, depth: int = 0) -> str:
        """The text that a value starts with, also through a variable: `f"{API}/login"` ->
        "http://api.example.com". Empty when it is not written in the code."""
        if depth > MAX_DEPTH:
            return ""
        if isinstance(node, ast.Constant):
            return node.value if isinstance(node.value, str) else ""
        if isinstance(node, ast.Name):
            values = self.values_of(node.id)
            return self.text_start(values[0], depth + 1) if len(values) == 1 else ""
        first = next((p for p in _pieces(node) if not is_constant(p, "")), node)
        return "" if first is node else self.text_start(first, depth + 1)

    # Correccion - Poll: una direccion que empieza con un valor del programa tiene servidor fijo
    def fixed_url(self, node: ast.AST, depth: int = 0) -> bool:
        """The input does not choose the server: `f"https://api.example.com/users/{id}"`,
        `f"{settings.API_URL}/users/{id}"`, also through a variable."""
        if depth > MAX_DEPTH:
            return False
        if isinstance(node, ast.Name):
            values = self.values_of(node.id)
            return bool(values) and all(self.fixed_url(value, depth + 1) for value in values)
        pieces = _pieces(node)
        for piece in pieces if len(pieces) > 1 else []:
            if isinstance(piece, ast.Constant):
                if FIXED_HOST.match(str(piece.value)):
                    return True
            else:
                return not self.from_request(piece)
        return False

    def stays_in_site(self, node: ast.AST, depth: int = 0) -> bool:
        """An address that starts with a path of the site or with a fixed host:
        `"/users/" + name`, `url_for("login") + "?next=" + name`."""
        if isinstance(node, ast.Name) and depth <= MAX_DEPTH:
            values = self.values_of(node.id)
            return bool(values) and all(self.stays_in_site(v, depth + 1) for v in values)
        pieces = [p for p in _pieces(node) if not is_constant(p, "")]
        first = pieces[0] if len(pieces) > 1 else None
        if isinstance(first, ast.Constant) and not str(first.value).startswith("http"):
            return True
        return self.fixed_url(node)

    # --- the file and the findings ---

    def called_names(self) -> set[str]:
        """The functions that the file calls: `bcrypt.hashpw(...)` -> "hashpw"."""
        if self._called is None:
            calls = [node for node in self.nodes if isinstance(node, ast.Call)]
            self._called = {name_of(call.func) for call in calls}
        return self._called

    def has_name(self, pattern: re.Pattern[str]) -> bool:
        """A variable or a parameter of the file has a name like this."""
        return any(
            pattern.search(node.arg if isinstance(node, ast.arg) else node.id)
            for node in self.nodes
            if isinstance(node, ast.arg | ast.Name)
        )

    def mentions(self, word: str) -> bool:
        """A text of the file has this word (in lower case)."""
        return any(
            isinstance(node, ast.Constant)
            and isinstance(node.value, str)
            and word in node.value.casefold()
            for node in self.nodes
        )

    def in_non_production_file(self) -> bool:
        """The file or the class around the node is for tests or local development."""
        return for_development(self.path, self.classes)

    # Correccion - Poll: el mensaje dice cuando el valor es texto escrito por un modelo de IA
    # Correccion - Poll: y nombra la funcion que pasa la entrada a una funcion auxiliar (#132)
    def report(self, rule: Rule, node: ast.AST) -> None:
        line = getattr(node, "lineno", 1)
        # `return jsonify(traceback.format_exc()), 500` matches twice: report it once.
        if not any(f.rule_id == rule.rule_id and f.line == line for f in self.findings):
            if self.from_model(node):
                self.findings.append(rule.finding_from_model(self.path, line))
            elif self.helper is not None:
                helper, caller = self.helper
                message = f"{rule.title}: the value is input that {caller}() passes to {helper}()"
                self.findings.append(rule.finding(self.path, line, message))
            else:
                self.findings.append(rule.finding(self.path, line))

    # Correccion - Poll: los argumentos de una herramienta tambien los escribe el modelo (#207)
    def from_model(self, node: ast.AST, depth: int = 0) -> bool:
        """The node holds the answer of an AI model or an argument that a model gives to a tool,
        directly or through a variable."""
        if depth > 2 * MAX_DEPTH or not self.scopes:
            return False
        if is_model_answer(node):
            return True
        if isinstance(node, ast.Name):
            scope = self.scopes[-1]
            return node.id in scope.tool_inputs or any(
                self.from_model(value, depth + 1) for value in scope.assigned.get(node.id, [])
            )
        return any(self.from_model(child, depth + 1) for child in ast.iter_child_nodes(node))
