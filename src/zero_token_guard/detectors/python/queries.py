"""Rules for texts that run something and are not SQL, built with input (#213).

- ZTG-PY-048 A search in an LDAP directory (ldap3, python-ldap) whose filter is built with input:
  `*` or `)(uid=admin` changes who is found. `escape_filter_chars` is accepted.
- ZTG-PY-049 An XPath expression built with input (lxml, `xml.etree`). The variables of lxml
  (`xpath("//u[@n=$n]", n=name)`) are accepted.
- ZTG-PY-050 A CSV file with text from the request: a cell that starts with `=` runs as a formula
  when somebody opens the file in a spreadsheet. Medium severity, because many of these files
  are only read by programs.
"""

from __future__ import annotations

import ast

from zero_token_guard.detectors.python.context import Context
from zero_token_guard.detectors.python.nodes import keyword_value
from zero_token_guard.detectors.python.rule import python_rule
from zero_token_guard.findings import Severity

LDAP_RULE = python_rule(
    "ZTG-PY-048",
    "LDAP injection",
    "CWE-90",
    "A05",
    "escape the value with escape_filter_chars(value) before you put it in the filter",
    "LDAP_Injection_Prevention_Cheat_Sheet",
)
XPATH_RULE = python_rule(
    "ZTG-PY-049",
    "XPath injection",
    "CWE-643",
    "A05",
    "pass the value as a variable: tree.xpath('//user[@name=$name]', name=value)",
    "Injection_Prevention_Cheat_Sheet",
)
CSV_RULE = python_rule(
    "ZTG-PY-050",
    "Spreadsheet formula written by the user",
    "CWE-1236",
    "A05",
    "put ' before the values that start with =, +, - or @",
    "Injection_Prevention_Cheat_Sheet",
    severity=Severity.MEDIUM,
)
LDAP_MODULES = frozenset({"ldap", "ldap3"})
#: The methods that search, and the position of the filter: ldap3 and python-ldap.
LDAP_METHODS = {"search": 1, "search_s": 2, "search_st": 2, "search_ext": 2, "search_ext_s": 2}
XPATH_METHODS = frozenset({"xpath", "XPath", "ETXPath", "find", "findall", "findtext", "iterfind"})


def check_call(node: ast.Call, name: str, owner: str, context: Context) -> None:
    if name in LDAP_METHODS and isinstance(node.func, ast.Attribute):
        position = LDAP_METHODS[name]
        query = node.args[position] if len(node.args) > position else None
        for keyword in ("search_filter", "filterstr"):
            query = query or keyword_value(node, keyword)
        if context.from_request(query) and _is_ldap(query, context):
            context.report(LDAP_RULE, node)

    if name in XPATH_METHODS and node.args and context.modules & {"lxml", "xml", "defusedxml"}:
        # `text.find(name)` searches in a text: only an expression with a path counts
        if context.from_request(node.args[0]) and "/" in context.constant_text(node.args[0]):
            context.report(XPATH_RULE, node)

    if name in {"writerow", "writerows"} and "csv" in context.modules and node.args:
        if _has_input(node.args[0], context) and not context.in_non_production_file():
            context.report(CSV_RULE, node)


def _is_ldap(query: ast.expr | None, context: Context) -> bool:
    """The file imports a library for LDAP, or the filter looks like one: `(uid=...)`."""
    if context.modules & LDAP_MODULES:
        return True
    text = context.constant_text(query).lstrip() if query is not None else ""
    return text.startswith("(") and "=" in text


def _has_input(row: ast.expr, context: Context) -> bool:
    """`[request.form["name"], ...]`, `{"name": request.form["name"]}`, or a variable."""
    if isinstance(row, ast.List | ast.Tuple):
        return any(_has_input(item, context) for item in row.elts)
    if isinstance(row, ast.Dict):
        return any(_has_input(value, context) for value in row.values)
    return context.from_request(row)
