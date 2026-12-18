"""The detector for Python (issue #18): it walks through the syntax tree and calls the rules.

A new rule goes in the file of its family, not here: each family checks every call, and some of
them also the functions, the assignments or the returned values.

Input is also followed into the functions of the same file (#132): when a call such as
`fetch(request.args["url"])` gives input to a function of the file, that function is checked
again with the parameter as input, up to `HELPER_STEPS` times (a helper that calls another).
"""

from __future__ import annotations

import ast
import dataclasses
from pathlib import Path

from zero_token_guard.detectors.base import PYTHON_EXTENSIONS, Detector, SourceFile
from zero_token_guard.detectors.notebooks import NOTEBOOK_SUFFIX, is_notebook, python_of
from zero_token_guard.detectors.python import (
    access,
    auth,
    crypto,
    html,
    injection,
    leaks,
    models,
    queries,
    regexes,
    settings,
    system,
    transport,
    web,
    webhooks,
)
from zero_token_guard.detectors.python.context import Context, Scope
from zero_token_guard.detectors.python.nodes import imported_modules, name_of, owner_of
from zero_token_guard.detectors.python.routes import (
    request_parameters,
    safe_fields,
    tool_parameters,
)
from zero_token_guard.detectors.python.rule import DETECTOR_NAME
from zero_token_guard.findings import Finding

FAMILIES = (
    injection,
    html,
    web,
    auth,
    access,
    crypto,
    leaks,
    models,
    queries,
    regexes,
    settings,
    system,
    transport,
    webhooks,
)
#: How many times input is followed into the functions of the file that receive it.
HELPER_STEPS = 3
Function = ast.FunctionDef | ast.AsyncFunctionDef


def _checks(moment: str) -> list:
    """The functions of the families that want to see this kind of node."""
    return [getattr(family, moment) for family in FAMILIES if hasattr(family, moment)]


CALL_CHECKS = _checks("check_call")
RETURN_CHECKS = _checks("check_return")
DEFINITION_CHECKS = _checks("check_definition")
ASSIGNMENT_CHECKS = _checks("check_assignment")
MODULE_CHECKS = _checks("check_module")
TRY_CHECKS = _checks("check_try")
COMPARE_CHECKS = _checks("check_compare")


class _Visitor(ast.NodeVisitor):
    def __init__(self, context: Context) -> None:
        self.context = context
        #: Functions of the file that got input in a call, to check again.
        self.pending: dict[int, Function] = {}

    # Correccion - Poll: el mensaje nombra la funcion que pasa la entrada, aunque este antes (#207)
    # Correccion - Poll: los argumentos de las herramientas de un modelo son entrada (#207)
    def _visit_function(self, node: ast.AST) -> None:
        scope = Scope(function=node)
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            classes = self.context.class_definitions
            scope.inputs = request_parameters(node, self.context.modules, classes)
            scope.tool_inputs = tool_parameters(node, self.context.modules, classes)
            scope.inputs |= scope.tool_inputs
            if self.context.helper is not None:
                scope.inputs |= self.context.helper_inputs.get(id(node), set())
            if scope.inputs:
                scope.safe_fields = safe_fields(node, classes)
            for check in DEFINITION_CHECKS:
                check(node, self.context)
        self.context.scopes.append(scope)
        self.generic_visit(node)
        self.context.scopes.pop()

    visit_FunctionDef = _visit_function
    visit_AsyncFunctionDef = _visit_function
    visit_Lambda = _visit_function

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        for check in DEFINITION_CHECKS:
            check(node, self.context)
        self.context.classes.append(node.name)
        self.generic_visit(node)
        self.context.classes.pop()

    def visit_Assign(self, node: ast.Assign) -> None:
        self.generic_visit(node)
        for target in node.targets:
            if isinstance(target, ast.Name):
                self.context.scopes[-1].add(target.id, node.value)
            for check in ASSIGNMENT_CHECKS:
                check(node, target, self.context)

    def visit_withitem(self, node: ast.withitem) -> None:
        # `async with httpx.AsyncClient() as client:`
        self.generic_visit(node)
        if isinstance(node.optional_vars, ast.Name):
            self.context.scopes[-1].add(node.optional_vars.id, node.context_expr)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        self.generic_visit(node)
        if isinstance(node.target, ast.Name) and node.value is not None:
            self.context.scopes[-1].add(node.target.id, node.value)

    def visit_AugAssign(self, node: ast.AugAssign) -> None:
        # `query += f"... {x}"` makes `query` dynamic.
        self.generic_visit(node)
        if isinstance(node.target, ast.Name) and isinstance(node.op, ast.Add):
            added = ast.BinOp(left=ast.Constant(""), op=ast.Add(), right=node.value)
            self.context.scopes[-1].add(node.target.id, added)

    def visit_Call(self, node: ast.Call) -> None:
        self.generic_visit(node)
        name, owner = name_of(node.func), owner_of(node.func)
        for check in CALL_CHECKS:
            check(node, name, owner, self.context)
        self._gives_input(node)

    def _gives_input(self, node: ast.Call) -> None:
        """`fetch(request.args["url"])`, where `fetch` is a function of the file: remember that
        its parameter gets input, and who passes it."""
        target = None
        if isinstance(node.func, ast.Name) or owner_of(node.func) in {"self", "cls"}:
            target = self.context.functions.get(name_of(node.func))
        scope = self.context.scopes[-1]
        if target is None or target is scope.function:
            return
        positional = [a.arg for a in [*target.args.posonlyargs, *target.args.args]]
        if isinstance(node.func, ast.Attribute) and positional[:1] in (["self"], ["cls"]):
            positional = positional[1:]
        given = set()
        for parameter, argument in zip(positional, node.args, strict=False):
            if isinstance(argument, ast.Starred):
                break
            if self.context.from_request(argument):
                given.add(parameter)
        named = set(positional) | {a.arg for a in target.args.kwonlyargs}
        for keyword in node.keywords:
            if keyword.arg in named and self.context.from_request(keyword.value):
                given.add(keyword.arg)
        known = self.context.helper_inputs.setdefault(id(target), set())
        if given - known:
            known |= given
            caller = getattr(scope.function, "name", "") or "the module"
            self.context.callers.setdefault(id(target), caller)
            self.pending[id(target)] = target

    def visit_Compare(self, node: ast.Compare) -> None:
        self.generic_visit(node)
        for check in COMPARE_CHECKS:
            check(node, self.context)

    def visit_Return(self, node: ast.Return) -> None:
        self.generic_visit(node)
        for check in RETURN_CHECKS:
            check(node, self.context)

    def visit_Module(self, node: ast.Module) -> None:
        self.context.nodes = list(ast.walk(node))
        self.context.modules = imported_modules(self.context.nodes)
        definitions: dict[str, list[Function]] = {}
        for child in self.context.nodes:
            if isinstance(child, Function):
                definitions.setdefault(child.name, []).append(child)
        # Two functions with the same name: the call could be either, so it is not followed.
        self.context.functions = {name: d[0] for name, d in definitions.items() if len(d) == 1}
        self.context.class_definitions = {
            statement.name: statement
            for statement in node.body
            if isinstance(statement, ast.ClassDef)
        }
        self.generic_visit(node)
        for check in MODULE_CHECKS:
            check(node, self.context)
        for block in self.context.nodes:
            body = getattr(block, "body", None)
            for index, statement in enumerate(body if isinstance(body, list) else ()):
                if isinstance(statement, ast.Try):
                    for check in TRY_CHECKS:
                        check(statement, body[index + 1 :], self.context)


class PythonRulesDetector(Detector):
    name = DETECTOR_NAME
    extensions = PYTHON_EXTENSIONS | {NOTEBOOK_SUFFIX}

    # Correccion - Poll: also reads Python scripts without an extension, such as bin/deploy (#199)
    def handles(self, path: Path) -> bool:
        return super().handles(path) or not path.suffix

    # Correccion - Poll: also reads the code cells of Jupyter notebooks (#156)
    def scan(self, source: SourceFile) -> list[Finding]:
        if is_notebook(source.path):
            return _scan_notebook(self, source)
        tree = source.python_ast
        if tree is None:
            return []  # not Python, or not readable: `source.broken_line` says it
        context = Context(source.path)
        # The runner reports a RecursionError as a check that failed.
        visitor = _Visitor(context)
        visitor.visit(tree)
        for _ in range(HELPER_STEPS):
            pending, visitor.pending = visitor.pending, {}
            for function in pending.values():
                context.helper = (function.name, context.callers[id(function)])
                visitor.visit(function)
            context.helper = None
        return sorted(context.findings, key=lambda f: (f.line, f.rule_id))


def _scan_notebook(detector: PythonRulesDetector, source: SourceFile) -> list[Finding]:
    """The findings of the code cells, at the line of the notebook and with their cell."""
    code, origins = python_of(source.text)
    if not origins:
        return []
    joined = SourceFile(source.path.with_name(source.path.name + ".py"), code)
    found = []
    for finding in detector.scan(joined):
        if not 1 <= finding.line <= len(origins):
            continue
        origin = origins[finding.line - 1]
        where = f"(cell {origin.cell}, line {origin.line})"
        found.append(
            dataclasses.replace(
                finding,
                file=source.path,
                line=origin.file_line,
                message=f"{finding.message} {where}",
            )
        )
    return found
