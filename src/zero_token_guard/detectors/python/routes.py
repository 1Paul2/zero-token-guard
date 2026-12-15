"""Which parameters of a view come from the request.

- Flask and others: the ones in the address, `@app.route("/files/<name>")`.
- FastAPI: every parameter (query, body, form) except the ones that the program fills, such as
  `Depends(...)`. The fields of a pydantic model (`body.url`) are input too.
- Functions that an AI model can call, such as the tools of an MCP server (#207): the model
  writes the arguments, and it may be repeating the text of a web page or an email.

Values that cannot carry an attack (`int`, `bool`, `Literal`, an `Enum`...) are left out.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterator

from zero_token_guard.detectors.python.nodes import keyword_value, name_of, owner_of

Function = ast.FunctionDef | ast.AsyncFunctionDef

#: `@app.route("/files/<path:name>")`, `@app.get("/f/{name}")`.
ROUTE_PARAMETER = re.compile(r"<(?:(?!int:|float:|uuid:)\w+:)?(\w+)>|\{(\w+)(?::[^}]*)?\}")
#: Values of these types cannot carry an attack: `def show(item_id: int)`.
SAFE_TYPES = frozenset({"int", "float", "bool", "UUID", "date", "datetime", "Decimal"})
#: Types made of others: `Optional[int]`, `list[int]`.
WRAPPERS = frozenset({"Optional", "Union", "List", "list", "Set", "set", "Tuple", "tuple"})
FASTAPI_DECORATORS = frozenset({"get", "post", "put", "patch", "delete", "api_route", "websocket"})
#: Parameters that FastAPI fills with its own objects.
FASTAPI_OBJECTS = frozenset(
    {"Request", "Response", "BackgroundTasks", "WebSocket", "HTTPConnection", "SecurityScopes"}
)
DEPENDENCIES = frozenset({"Depends", "Security"})
VALIDATORS = frozenset({"field_validator", "validator"})
#: Libraries whose decorators give a function to an AI model: MCP servers, LangChain, CrewAI,
#: Pydantic AI, the Agents SDK of OpenAI, Strands and smolagents.
TOOL_MODULES = frozenset(
    {
        "mcp", "fastmcp", "langchain", "langchain_core", "crewai", "crewai_tools",
        "pydantic_ai", "agents", "strands", "smolagents",
    }
)  # fmt: skip
#: `@mcp.tool()`, `@mcp.resource("notes://{name}")`, `@server.call_tool()`, `@agent.tool`.
TOOL_METHODS = frozenset({"tool", "tool_plain", "resource", "call_tool", "read_resource"})
#: `@tool`, `@tool("search")`, `@function_tool`.
TOOL_FUNCTIONS = frozenset({"tool", "function_tool"})
#: Parameters that the library fills, not the model: `ctx: Context`, `config: RunnableConfig`.
TOOL_OBJECTS = re.compile(r"Context(?:Wrapper)?$|^Injected|^RunnableConfig$|^ToolRuntime$")


def request_parameters(
    node: Function, modules: set[str], classes: dict[str, ast.ClassDef]
) -> set[str]:
    """`modules` are the ones that the file imports, and `classes` the ones it defines."""
    found: set[str] = set()
    fastapi = False
    for decorator in node.decorator_list:
        if not isinstance(decorator, ast.Call):
            continue
        fastapi |= "fastapi" in modules and name_of(decorator.func) in FASTAPI_DECORATORS
        for arg in decorator.args[:1]:
            if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                found |= {a or b for a, b in ROUTE_PARAMETER.findall(arg.value)}
    return {
        parameter.arg
        for parameter, default in _parameters(node)
        if (parameter.arg in found or fastapi and not _filled_by_program(parameter, default))
        and not _safe_value(parameter.annotation, default, classes)
    }


def tool_parameters(
    node: Function, modules: set[str], classes: dict[str, ast.ClassDef]
) -> set[str]:
    """The arguments that an AI model writes when it calls this function."""
    if not any(_gives_tool(decorator, modules) for decorator in node.decorator_list):
        return set()
    return {
        parameter.arg
        for parameter, default in _parameters(node)
        if parameter.arg not in {"self", "cls", "ctx"}
        and not _filled_by_program(parameter, default)
        and not _filled_by_library(parameter)
        and not _safe_value(parameter.annotation, default, classes)
    }


def _gives_tool(decorator: ast.expr, modules: set[str]) -> bool:
    function = decorator.func if isinstance(decorator, ast.Call) else decorator
    if isinstance(function, ast.Name):
        return function.id in TOOL_FUNCTIONS and bool(modules & TOOL_MODULES)
    # `from app import mcp` and then `@mcp.tool()`: the file does not import the library.
    return name_of(function) in TOOL_METHODS and (
        bool(modules & TOOL_MODULES) or "mcp" in owner_of(function).casefold()
    )


def _filled_by_library(parameter: ast.arg) -> bool:
    nodes = ast.walk(parameter.annotation) if parameter.annotation else ()
    return any(TOOL_OBJECTS.search(name_of(node)) for node in nodes)


def safe_fields(node: Function, classes: dict[str, ast.ClassDef]) -> set[str]:
    """`body.page`, when the model of `body` says that `page` is a number or checks it."""
    found = set()
    for parameter, _ in _parameters(node):
        model = classes.get(name_of(parameter.annotation)) if parameter.annotation else None
        for statement in model.body if model else []:
            names = []
            if isinstance(statement, ast.AnnAssign):
                if _safe_value(statement.annotation, statement.value, classes):
                    names = [name_of(statement.target)]
            elif isinstance(statement, Function):  # `@field_validator("url")`
                names = [
                    arg.value
                    for decorator in statement.decorator_list
                    if isinstance(decorator, ast.Call) and name_of(decorator.func) in VALIDATORS
                    for arg in decorator.args
                    if isinstance(arg, ast.Constant)
                ]
            found |= {f"{parameter.arg}.{name}" for name in names}
    return found


def _parameters(node: Function) -> Iterator[tuple[ast.arg, ast.expr | None]]:
    """Each parameter with its default value."""
    arguments = node.args
    named = [*arguments.posonlyargs, *arguments.args]
    without = len(named) - len(arguments.defaults)
    yield from zip(named, [None] * without + arguments.defaults, strict=True)
    yield from zip(arguments.kwonlyargs, arguments.kw_defaults, strict=True)


def _filled_by_program(parameter: ast.arg, default: ast.expr | None) -> bool:
    """`db: Session = Depends(get_db)`, `user: Annotated[User, Depends(get_user)]`,
    `request: Request`, `self`."""
    if isinstance(default, ast.Call) and name_of(default.func) in DEPENDENCIES:
        return True
    if parameter.annotation is None:
        return parameter.arg in {"self", "cls"}
    names = {name_of(child) for child in ast.walk(parameter.annotation)}
    if names & DEPENDENCIES or name_of(parameter.annotation) in FASTAPI_OBJECTS:
        return True
    # `user: CurrentUser`, `db: SessionDep`: names that people give to a dependency.
    return name_of(parameter.annotation).startswith("Current") or any(
        name.endswith(("Dep", "Session")) for name in names
    )


def _safe_value(
    annotation: ast.expr | None, default: ast.expr | None, classes: dict[str, ast.ClassDef]
) -> bool:
    if isinstance(default, ast.Call):  # `name: str = Path(pattern="^[a-z]+$")`
        if keyword_value(default, "pattern") or keyword_value(default, "regex"):
            return True
    if annotation is None:
        return False
    if isinstance(annotation, ast.Constant):
        return annotation.value is None
    if isinstance(annotation, ast.BinOp):  # `int | None`
        return _safe_value(annotation.left, None, classes) and _safe_value(
            annotation.right, None, classes
        )
    if isinstance(annotation, ast.Subscript):
        inside = annotation.slice
        parts = inside.elts if isinstance(inside, ast.Tuple) else [inside]
        kind = name_of(annotation.value)
        if kind == "Annotated":
            return any(_safe_value(parts[0], part, classes) for part in parts)
        return kind == "Literal" or (
            kind in WRAPPERS and all(_safe_value(part, None, classes) for part in parts)
        )
    name = name_of(annotation)
    bases = classes[name].bases if name in classes else []
    return name in SAFE_TYPES or any(name_of(base).endswith("Enum") for base in bases)
