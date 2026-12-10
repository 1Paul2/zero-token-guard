"""The rule for SQL built with values.

- ZTG-JS-004 SQL written in a template literal with `${...}`, or joined to a value with `+`
  or `+=` (tagged templates such as sql`...` are parameterized by the driver and not
  reported; neither are constants, escaped values and lists of placeholders).
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from zero_token_guard.detectors.common.views import Views, skip_space
from zero_token_guard.detectors.javascript.leaks import LOG_CALL
from zero_token_guard.detectors.javascript.rule import js_rule
from zero_token_guard.rules import Rule

SQL_RULE = js_rule(
    "ZTG-JS-004",
    "SQL injection",
    "CWE-89",
    "A05",
    "use placeholders, e.g. db.query('... WHERE id = $1', [id]), or the driver's sql`` tag",
    "SQL_Injection_Prevention_Cheat_Sheet",
)

SQL_START = re.compile(
    r"^\s*(?:SELECT\b[\s\S]*\bFROM\b|INSERT\s+INTO\b|UPDATE\b[\s\S]*\bSET\b|DELETE\s+FROM\b"
    r"|REPLACE\s+INTO\b|MERGE\s+INTO\b|DROP\s+(?:TABLE|DATABASE)\b|ALTER\s+TABLE\b"
    r"|CREATE\s+TABLE\b|WITH\s+\w+\s+AS\s*\()",
    re.IGNORECASE,
)
#: A string that starts like a query; the rest of the query may come after the first `+`.
SQL_VERB = re.compile(
    r"^\s*(?:SELECT|INSERT|UPDATE|DELETE|REPLACE|MERGE|DROP|ALTER|CREATE|WITH)\b", re.IGNORECASE
)
#: `sql = ` (or `let sql: string = `) right before the string that starts a query.
QUERY_NAME = re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]*)\s*(?::\s*string\s*)?=\s*$")
#: Text for people, not a query: `new Error("DELETE FROM users failed: " + reason)`.
MESSAGE_CALL = re.compile(
    r"(?:Error|Exception|[wW]arn(?:ing)?|assert\w*|describe|it|test)\s*\(\s*$"
)
#: Constants written in capitals (`USERS_TABLE`, `tables.USERS`) and numbers.
CONSTANT_PART = re.compile(r"(?:[\w$]+\s*\.\s*)*[A-Z][A-Z0-9_]*|\d+")
#: Numbers, values escaped by the driver (`mysql.escapeId(column)`), and lists of placeholders
#: (`ids.map(() => '?').join(', ')`).
SAFE_PART = re.compile(
    r"^(?:Number|parseInt|parseFloat|BigInt)\s*\(|\bescape\w*\s*\(|placeholders?\b"
    r"|(['\"`])\s*[?$]\s*\1",
    re.IGNORECASE,
)
#: Extra evidence required when the SQL keyword is not written in capitals, so prose such as
#: `Select an option from ${list}` is not taken for a query.
SQL_EVIDENCE = re.compile(r"\bwhere\b|=|\*|\bvalues\s*\(", re.IGNORECASE)


# Correccion - Poll: el SQL armado con `+` o `+=` tambien se reporta, y `$${n}` (el numero
# de un parametro) ya no cuenta como un valor dentro de la consulta
def find(views: Views) -> Iterator[tuple[Rule, int]]:
    text = views.text
    for token in views.tokens:
        if token.kind != "template":
            continue
        body = text[token.start + 1 : token.end - 1]
        tagged = token.start > 0 and (
            text[token.start - 1].isalnum() or text[token.start - 1] in "_$)]."
        )
        if _has_value(body) and not tagged and _looks_like_sql(body):
            yield SQL_RULE, token.start
    for offset in _concatenated_queries(views):
        yield SQL_RULE, offset


def _has_value(body: str) -> bool:
    """True if a template puts a value in its text. `$${n}` only writes the number of a
    placeholder (`$1`), so it does not count."""
    return "${" in body.replace("$${", "")


def _part_end(code: str, i: int) -> int:
    """Where the operand of a `+` expression that starts at `i` ends."""
    depth = 0
    for j in range(i, len(code)):
        char = code[j]
        if char in "([{":
            depth += 1
        elif char in ")]}":
            if depth == 0:
                return j
            depth -= 1
        elif depth == 0 and char in "+,;?:":
            return j
        elif depth == 0 and char == "\n" and code[i:j].strip():
            if code[j:].lstrip()[:1] not in {"+", "."}:
                return j
    return len(code)


def _is_safe_part(views: Views, start: int, end: int, before: str) -> bool:
    """True if this operand cannot carry an injection. `before` is the text it follows."""
    text = views.text[start:end].strip()
    if before.endswith(("$", "@p")):
        return True  # `' WHERE id = $' + values.length`: the number of a placeholder
    if CONSTANT_PART.fullmatch(text) or SAFE_PART.search(text):
        return True
    # `(descending ? 'DESC' : 'ASC')`: one of two texts written in the code.
    code = views.code[start:end].strip()
    if not (code.startswith("(") and code.endswith(")") and "?" in code) or "${" in text:
        return False
    branches = re.split(r"[?:]", code[1:-1])[1:]
    return all(re.fullmatch(r"\s*(['\"`])\s*\1\s*", branch) for branch in branches)


def _concatenation(views: Views, i: int) -> tuple[str, bool]:
    """Read the `+` expression that starts at `i`. Returns its constant text, with a space in
    place of every other operand, and whether one of those operands is a value that the query
    should receive as a parameter."""
    words, has_value = "", False
    while True:
        i = skip_space(views.text, i)
        token = views.literal_at(i)
        if token is not None:
            body = views.text[token.start + 1 : token.end - 1]
            has_value |= token.kind == "template" and _has_value(body)
            words += body
            # `'?, '.repeat(n)`: a call on a constant text.
            after = skip_space(views.code, token.end)
            end = _part_end(views.code, after) if views.code[after : after + 1] == "." else after
        else:
            end = _part_end(views.code, i)
            if end <= i:
                return words, has_value
            has_value |= not _is_safe_part(views, i, end, words)
            words += " "
        i = skip_space(views.text, end)
        if views.text[i : i + 1] != "+" or views.text[i : i + 2] in {"++", "+="}:
            return words, has_value
        i += 1


def _concatenated_queries(views: Views) -> list[int]:
    """Where a query is built with `+`: `'SELECT ... WHERE id = ' + id`, and the pieces added
    later to a variable that holds one (`sql += ' WHERE id = ' + id`)."""
    found, names = [], set()
    for token in views.tokens:
        if token.kind not in {"string", "template"}:
            continue
        if not SQL_VERB.match(views.text[token.start + 1 : token.end - 1]):
            continue
        before = views.code[max(0, token.start - 200) : token.start]
        if MESSAGE_CALL.search(before) or LOG_CALL.search(before.rstrip()[-60:] + " "):
            continue
        words, has_value = _concatenation(views, token.start)
        if not _looks_like_sql(words):
            continue
        joined = views.text[skip_space(views.text, token.end) :][:1] == "+"
        if has_value and joined:
            found.append(token.start)
        name = QUERY_NAME.search(before)
        if name:
            names.add(name.group(1))
    for name in names:
        # `sql += <text>` and `sql = sql + <text>`.
        added = re.compile(
            rf"(?<![\w$.]){re.escape(name)}\s*(?:\+=|=\s*{re.escape(name)}\s*\+(?![+=]))"
        )
        for match in added.finditer(views.code):
            start = skip_space(views.text, match.end())
            # Another variable (`sql += where`) is usually a clause made of placeholders.
            if views.literal_at(start) and _concatenation(views, start)[1]:
                found.append(match.start())
    return found


def _looks_like_sql(body: str) -> bool:
    match = SQL_START.match(body)
    if match is None:
        return False
    verb = match.group(0).split()[0]
    return verb.isupper() or bool(SQL_EVIDENCE.search(body))
