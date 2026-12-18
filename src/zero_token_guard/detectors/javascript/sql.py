"""The rule for SQL built with values.

- ZTG-JS-004 SQL written in a template literal with `${...}`, or joined to a value with `+`
  or `+=` (tagged templates such as sql`...` are parameterized by the driver and not
  reported; neither are constants, escaped values and lists of placeholders).
- ZTG-JS-031 NoSQL injection: `$where` or `$function` built with values, or the body or query
  string of the request passed straight into a MongoDB filter (`findOne({ password:
  req.body.password })`), where `{"$ne": null}` matches every user. `String(...)`, `$eq`, the
  `where` of SQL libraries and files that check the body with a schema are not reported.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from zero_token_guard.detectors.common.sql import SQL_VERB, looks_like_sql
from zero_token_guard.detectors.common.views import (
    Token,
    Views,
    call_arguments,
    first_argument_end,
    skip_space,
)
from zero_token_guard.detectors.javascript.leaks import LOG_CALL
from zero_token_guard.detectors.javascript.request import direct_input, input_names
from zero_token_guard.detectors.javascript.rule import js_rule
from zero_token_guard.detectors.javascript.values import is_constant_value
from zero_token_guard.rules import Rule

SQL_RULE = js_rule(
    "ZTG-JS-004",
    "SQL injection",
    "CWE-89",
    "A05",
    "use placeholders, e.g. db.query('... WHERE id = $1', [id]), or the driver's sql`` tag",
    "SQL_Injection_Prevention_Cheat_Sheet",
)

NOSQL_RULE = js_rule(
    "ZTG-JS-031",
    "NoSQL injection",
    "CWE-943",
    "A05",
    "use String(value) or { $eq: value } for each field, or check the body with a schema",
    "NoSQL_Security_Cheat_Sheet",
)
#: Methods of MongoDB and Mongoose whose first argument is a filter.
MONGO_CALL = re.compile(
    r"\.\s*(?:find|findOne|findOneAnd(?:Update|Delete|Replace)|(?:update|delete)(?:One|Many)"
    r"|replaceOne|countDocuments|exists)\s*\("
)
#: The body and the query string can hold objects (`password[$ne]=`); path parameters cannot.
BODY = re.compile(r"(?<![\w$.])(?:req|request|ctx\s*\.\s*request)\s*\.\s*(?:body|query)\b")
BODY_VALUE = re.compile(
    r"(?:req|request|ctx\s*\.\s*request)\s*\.\s*(?:body|query)"
    r"(?:\s*\.\s*[\w$]+|\s*\[[^\[\]]*\])*"
)
#: `email: req.body.email` and `email` (shorthand) in a filter, but not `$eq: ...`.
FILTER_FIELD = re.compile(
    r"""(?:^|[{,])\s*(?:(['"]?)(?P<key>[\w$]+)\1\s*:\s*(?P<value>[^,{}]+?)|(?P<short>[\w$]+))"""
    r"\s*(?=[,}])"
)
#: Operators whose value MongoDB runs as JavaScript.
CODE_OPERATOR = re.compile(r"""(['"]?)\$(?P<operator>where|function|accumulator)\1\s*:\s*""")
FUNCTION_BODY = re.compile(r"""(['"]?)(?:body|init|accumulate)\1\s*:\s*""")
#: A check of the body with a schema, or a filter that removes the `$` keys.
SCHEMA = re.compile(
    r"\bz\s*\.\s*object\b|\bJoi\s*\.|\byup\s*\.|\bvalidationResult\b|\bcheckSchema\b"
    r"|\bcelebrate\b|\bnew\s+Ajv\b|\bsanitizeFilter\b|mongo-sanitize|\bmongoSanitize\b"
)

#: `sql = ` (or `let sql: string = `) right before the string that starts a query.
QUERY_NAME = re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]*)\s*(?::\s*string\s*)?=\s*$")
#: Text for people, not a query: `new Error("DELETE FROM users failed: " + reason)`.
MESSAGE_CALL = re.compile(
    r"(?:Error|Exception|[wW]arn(?:ing)?|assert\w*|describe|it|test)\s*\(\s*$"
)
#: `const table = 'users';`, `export const LIMIT = 50`: a top-level name with a fixed value.
MODULE_CONSTANT = re.compile(
    r"^(?:export[ \t]+)?const[ \t]+([A-Za-z_$][\w$]*)[ \t]*(?::[ \t]*[\w.]+[ \t]*)?=[ \t]*"
    r"""(?:'[^'\\\n]*'|"[^"\\\n]*"|`[^`$\\]*`|-?\d[\d_.]*)[ \t]*;?[ \t]*$""",
    re.MULTILINE,
)
#: Every `const`, `let` or `var` of a name.
DECLARATION = r"(?<![\w$.])(?:const|let|var)\s+{name}(?![\w$])"
#: The name in the parameters of a function: `(table) => {`, `function f(a, table) {`.
PARAMETER = (
    r"\([^()]*(?<![\w$.]){name}(?![\w$])[^()]*\)\s*(?::\s*[\w<>\[\]|. ]+)?\s*(?:=>|\{{)"
    r"|(?<![\w$.]){name}\s*=>"
)
KNOWN_CONSTANTS = "sql: module constants"
#: Constants written in capitals (`USERS_TABLE`, `tables.USERS`) and numbers.
CONSTANT_PART = re.compile(r"(?:[\w$]+\s*\.\s*)*[A-Z][A-Z0-9_]*|\d+")
#: Numbers, values escaped by the driver (`mysql.escapeId(column)`), and lists of placeholders
#: (`ids.map(() => '?').join(', ')`).
SAFE_PART = re.compile(
    r"^(?:Number|parseInt|parseFloat|BigInt)\s*\(|\bescape\w*\s*\(|placeholders?\b"
    r"|(['\"`])\s*[?$]\s*\1",
    re.IGNORECASE,
)

#: A query that is the input itself: `db.query(req.body.sql)`, `knex.raw(answer)`.
QUERY_CALL = re.compile(
    r"(?<![\w$])[\w$]+\s*\.\s*(?:query|execute|raw|unsafe|\$queryRawUnsafe|\$executeRawUnsafe)\s*\("
)


# Correccion - Poll: el SQL armado con `+` o `+=` tambien se reporta, y `$${n}` (el numero
# de un parametro) ya no cuenta como un valor dentro de la consulta
# Correccion - Poll: una consulta que llega entera de la entrada (o de un modelo de IA) se reporta
def find(views: Views) -> Iterator[tuple[Rule, int]]:
    text = views.text
    for token in views.tokens:
        if token.kind != "template":
            continue
        body = text[token.start + 1 : token.end - 1]
        tagged = token.start > 0 and (
            text[token.start - 1].isalnum() or text[token.start - 1] in "_$)]."
        )
        if _has_value(views, token) and not tagged and looks_like_sql(body):
            yield SQL_RULE, token.start
    for offset in _concatenated_queries(views):
        yield SQL_RULE, offset
    for match in QUERY_CALL.finditer(views.code):
        span = call_arguments(views, match.end())
        if span and span[0] < span[1]:
            first = first_argument_end(views, *span)
            if views.code[span[0] : first].strip() and direct_input(views, span[0], first):
                yield SQL_RULE, match.start()
    if "$" in views.text or BODY.search(views.code):
        yield from _nosql(views)


# Correccion - Poll: the values of a template are judged like the parts joined with `+`:
# `${USERS_TABLE}` and a constant of the module do not count (#279)
def _has_value(views: Views, token: Token) -> bool:
    """True if a template puts a value in its text. `$${n}` only writes the number of a
    placeholder (`$1`), so it does not count, and neither do constants."""
    text = views.text
    i = token.start + 1
    while (hole := text.find("${", i, token.end - 1)) != -1:
        end = _hole_end(text, hole + 2, token.end - 1)
        if end is None or not _is_safe_part(views, hole + 2, end, text[token.start + 1 : hole]):
            return True
        i = end + 1
    return False


def _hole_end(text: str, start: int, stop: int) -> int | None:
    """Where the `}` that closes a `${` of a template is."""
    depth = 0
    for j in range(start, stop):
        if text[j] == "{":
            depth += 1
        elif text[j] == "}":
            if depth == 0:
                return j
            depth -= 1
    return None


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


# Correccion - Poll: a constant of the module written in lowercase is not a value (#279)
def _is_safe_part(views: Views, start: int, end: int, before: str) -> bool:
    """True if this operand cannot carry an injection. `before` is the text it follows."""
    text = views.text[start:end].strip()
    if before.endswith(("$", "@p")):
        return True  # `' WHERE id = $' + values.length`: the number of a placeholder
    if CONSTANT_PART.fullmatch(text) or SAFE_PART.search(text):
        return True
    if text in _module_constants(views):
        return True
    # `(descending ? 'DESC' : 'ASC')`: one of two texts written in the code.
    code = views.code[start:end].strip()
    if not (code.startswith("(") and code.endswith(")") and "?" in code) or "${" in text:
        return False
    branches = re.split(r"[?:]", code[1:-1])[1:]
    return all(re.fullmatch(r"\s*(['\"`])\s*\1\s*", branch) for branch in branches)


def _module_constants(views: Views) -> set[str]:
    """`const table = 'users';` at the top of the file: a name that only holds that text. A name
    declared again, or that a function gets as a parameter, is left out."""
    if KNOWN_CONSTANTS not in views.known:
        text = views.text
        names = {match.group(1) for match in MODULE_CONSTANT.finditer(text)}
        views.known[KNOWN_CONSTANTS] = {
            name
            for name in names
            if len(re.findall(DECLARATION.format(name=re.escape(name)), text)) == 1
            and not re.search(PARAMETER.format(name=re.escape(name)), text)
        }
    return views.known[KNOWN_CONSTANTS]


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
            has_value |= token.kind == "template" and _has_value(views, token)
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
        if not looks_like_sql(words):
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


def _nosql(views: Views) -> Iterator[tuple[Rule, int]]:
    for match in CODE_OPERATOR.finditer(views.text):
        if views.code[match.start()].isspace() and views.literal_at(match.start()) is None:
            continue  # inside a longer string
        if match.group("operator") == "where":
            if not _is_code_written(views, match.end()):
                yield NOSQL_RULE, match.start()
            continue
        span = call_arguments(views, match.end() + 1) if views.text[match.end()] == "{" else None
        for part in FUNCTION_BODY.finditer(views.text, *span) if span else ():
            if not _is_code_written(views, part.end()):
                yield NOSQL_RULE, match.start()
                break
    if not BODY.search(views.code) or SCHEMA.search(views.text):
        return
    names = input_names(views, BODY)
    for match in MONGO_CALL.finditer(views.code):
        span = call_arguments(views, match.end())
        if span is None:
            continue
        end = first_argument_end(views, *span)
        if re.search(r"\bwhere\s*:", views.code[span[0] : end]):
            continue  # Sequelize, TypeORM and Prisma take no `$` operators from text
        if _raw_input(views.text[span[0] : end].strip(), names):
            yield NOSQL_RULE, match.start()


def _is_code_written(views: Views, start: int) -> bool:
    """A string without values, or a function written in the code."""
    start = skip_space(views.text, start)
    if views.text.startswith("function", start) or views.text.startswith("(", start):
        return True
    return is_constant_value(views, start, ",}\n")


def _raw_input(value: str, names: set[str]) -> bool:
    """`req.body`, `filter` (a copy of it), or an object with a field that is one."""
    if BODY_VALUE.fullmatch(value) or value in names:
        return True
    if not value.startswith("{"):
        return False
    for field in FILTER_FIELD.finditer(value):
        if field.group("short"):
            if field.group("short") in names:
                return True
        elif not field.group("key").startswith("$"):
            inner = field.group("value").strip()
            if BODY_VALUE.fullmatch(inner) or inner in names:
                return True
    return False
