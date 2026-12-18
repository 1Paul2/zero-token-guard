"""Which values of the code come from the web request, or from the answer of an AI model:
whoever writes part of the prompt can choose that text (#146)."""

from __future__ import annotations

import re

from zero_token_guard.detectors.common.views import Views, blank_brackets, call_arguments
from zero_token_guard.detectors.javascript.checks import is_check
from zero_token_guard.detectors.javascript.values import with_templates

#: The answer of an AI model: OpenAI (`completion.choices[0].message.content`, `output_text`),
#: Anthropic (`msg.content[0].text`), Google (`generateContent(...)`), the Vercel AI SDK
#: (`generateText`) and LangChain (`llm.invoke(...)`). Keys in `[...]` are blanked first.
MODEL_ANSWER = (
    r"\.\s*choices\s*(?:\[[^\]]*\]\s*)?\.\s*(?:message\s*\.\s*content|text)\b"
    r"|\.\s*(?:completions|responses)\s*\.\s*(?:create|parse)\s*\("
    r"|\.\s*output_text\b|\.\s*content\s*(?:\[[^\]]*\]\s*)?\.\s*text\b"
    r"|\.\s*generateContent\s*\(|(?<![\w$.])(?:generateText|streamText|generateObject)\s*\("
    r"|(?<![\w$.])[\w$]*(?:llm|LLM|Llm|chat|Chat|chain|Chain|agent|Agent)[\w$]*\s*\.\s*"
    r"(?:invoke|predict|call)\s*\("
)
#: Parts of the request that the client controls (#131): Express and Fastify (`req.query`),
#: Next.js route handlers (`request.nextUrl.searchParams`, `new URL(request.url).searchParams`,
#: `await request.json()`), Hono (`c.req.query('url')`) and Koa (`ctx.query`,
#: `ctx.request.body`). In Koa the files of an upload are left to the rules for uploads: their
#: `path` is chosen by the server.
WEB_INPUT = (
    r"(?<![\w$.])(?:req|request)\s*\.\s*(?:query|params|body|files?|cookies)\b"
    r"|(?<![\w$.])(?:req|request)\s*\.\s*nextUrl\s*\.\s*searchParams\b"
    r"|\bnew\s+URL\s*\(\s*(?:req|request)\s*\.\s*url\s*\)\s*\.\s*searchParams\b"
    r"|(?<![\w$.])(?:req|request)\s*\.\s*(?:json|formData|text)\s*\(\s*\)"
    r"|(?<![\w$.])(?:c|ctx|context)\s*\.\s*req\s*\.\s*(?:query|queries|param|json|parseBody"
    r"|formData|valid|text)\b"
    r"|(?<![\w$.])ctx\s*\.\s*(?:query|params|request\s*\.\s*(?:body|query))\b"
)
#: Parts of the request that the client controls, and the answers of AI models.
REQUEST_INPUT = re.compile(WEB_INPUT + "|" + MODEL_ANSWER)
MODEL_INPUT = re.compile(MODEL_ANSWER)
#: `const name = <value>` and `const { a, b: c } = <value>`, up to the end of the statement.
DECLARATION = re.compile(
    r"\b(?:const|let|var)\s+(?:(?P<name>[\w$]+)|\{(?P<names>[^}]*)\})\s*=\s*(?P<value>[^;\n]+)"
)
#: Calls that check or reduce a path, so the result is no longer the client's raw input.
PATH_CHECK = re.compile(r"\bbasename\s*\(|\bsanitize\w*\s*\(", re.IGNORECASE)
#: A URL whose scheme and host are written in the code: only the path can change.
FIXED_HOST = re.compile(r"""^\s*['"`][a-z][a-z0-9+.\-]*://[^/'"`$]+/""", re.IGNORECASE)
#: A URL written as a template with its scheme: `http://${host}:${port}/${file}`.
TEMPLATE_URL = re.compile(
    r"""^\s*`[a-z][a-z0-9+.\-]*://(?P<host>(?:[^/`$]|\$\{[^}]*\})+)/""", re.IGNORECASE
)
#: `.test(` of a regex: `ID_PATTERN.test(id)`, `/^[a-z]+$/.test(req.params.id)`.
REGEX_TEST = re.compile(r"\.\s*test\s*\(")
#: `const ID_PATTERN = ` right before a regex literal.
REGEX_DECLARATION = re.compile(r"\b(?:const|let|var)\s+([\w$]+)\s*=\s*$")
#: Escapes that cannot match `.`, `/` or `\` in an allow-list: digits, word characters, `-`.
SAFE_ESCAPES = re.compile(r"\\[dw_\-]")


def input_names(views: Views, source: re.Pattern[str] = REQUEST_INPUT) -> set[str]:
    """Variables declared from request input anywhere in the file: `const file =
    req.query.file`, `const { name } = req.body`. A checked value (`path.basename(...)`) is
    not input any more. `source` is what counts as input."""
    if source.pattern not in views.known:
        views.known[source.pattern] = _input_names(views, source)
    return views.known[source.pattern]


# Correccion - Poll: tambien cuentan los params de las paginas de Next.js y los argumentos de
# las server actions, que cualquiera puede llamar (#131)
def _input_names(views: Views, source: re.Pattern[str]) -> set[str]:
    names: set[str] = framework_inputs(views)
    for match in DECLARATION.finditer(with_templates(views, 0, len(views.code))):
        value = blank_brackets(match.group("value"))
        if not source.search(value) or PATH_CHECK.search(value):
            continue
        text = views.text[match.start("value") : match.end("value")]
        if FIXED_HOST.match(text):
            continue  # `https://api.example.com/users/${req.params.id}`: only the path changes
        if is_check(text):
            continue  # `ALLOWED.includes(req.query.url) ? req.query.url : HOME`
        names |= declared_names(match)
    return names


def declared_names(match: re.Match[str]) -> set[str]:
    """The variables of a `DECLARATION`: `const name`, `const { a, b: c = 1 }`."""
    names = {match.group("name")} if match.group("name") else set()
    for part in (match.group("names") or "").split(","):
        local = part.split(":")[-1].split("=")[0].strip()
        if re.fullmatch(r"[\w$]+", local):
            names.add(local)
    return names


#: `export default async function Page({ params, searchParams })` in `app/.../page.tsx`, and
#: `export async function GET(request, { params })` in a `route.ts`.
PAGE_FILES = frozenset({"page", "route", "layout"})
PAGE_INPUTS = frozenset({"params", "searchParams"})
#: A server action: the file or the function starts with `"use server"`.
USE_SERVER = re.compile(r"""^\s*['"]use server['"]""")
EXPORTED_FUNCTION = re.compile(
    r"\bexport\s+(?:default\s+)?async\s+function\s*[\w$]*\s*\(|"
    r"\bexport\s+const\s+[\w$]+\s*=\s*async\s*\("
)
ANY_FUNCTION = re.compile(r"\basync\s+function\s*[\w$]*\s*\(|\basync\s*\(")


def framework_inputs(views: Views) -> set[str]:
    """Parameters that the framework fills with input: `params` and `searchParams` of a page,
    and every parameter of a server action (`"use server"`), since anyone can call one."""
    names: set[str] = set()
    if views.path.stem in PAGE_FILES:
        names |= {name for name in PAGE_INPUTS if re.search(rf"\b{name}\b", views.code)}
    whole_file = USE_SERVER.match(views.text) is not None
    for match in (EXPORTED_FUNCTION if whole_file else ANY_FUNCTION).finditer(views.code):
        span = call_arguments(views, match.end())
        if span is None:
            continue
        brace = views.code.find("{", span[1])
        if not whole_file and not USE_SERVER.match(views.text[brace + 1 : brace + 80]):
            continue
        for part in re.split(r"[,{}]", views.code[span[0] : span[1]]):
            local = part.split(":")[0].split("=")[0].strip()
            if re.fullmatch(r"[\w$]+", local):
                names.add(local)
    return names


def _is_path_safe_allow_list(literal: str) -> bool:
    """`/^[A-Za-z0-9_-]+$/`: anchored at both ends, and no `.`, `/`, `\\` or negated class,
    so a value that passes cannot leave a folder."""
    body = literal[1 : literal.rfind("/")]
    if len(body) < 2 or not (body.startswith("^") and body.endswith("$")):
        return False
    inner = SAFE_ESCAPES.sub("", body[1:-1])
    return not re.search(r"[./\\]|\[\^", inner)


def checked_values(views: Views) -> set[str]:
    """Values tested against such an allow-list anywhere in the file, without spaces:
    `id` in `if (!ID_PATTERN.test(id)) return ...`, or `req.params.id`."""
    if "checked" not in views.known:
        views.known["checked"] = _checked_values(views)
    return views.known["checked"]


def _checked_values(views: Views) -> set[str]:
    regexes = {t.end: t for t in views.tokens if t.kind == "regex"}
    safe_names = set()
    for token in regexes.values():
        if _is_path_safe_allow_list(views.text[token.start : token.end]):
            declared = REGEX_DECLARATION.search(views.code[: token.start])
            if declared:
                safe_names.add(declared.group(1))
    checked = set()
    for match in REGEX_TEST.finditer(views.code):
        before = views.code[: match.start()].rstrip()
        token = regexes.get(len(before))  # a regex token ends after its flags
        name = None if token else re.search(r"(?<![\w$.])([\w$]+)$", before)
        safe = (
            token is not None and _is_path_safe_allow_list(views.text[token.start : token.end])
        ) or (name is not None and name.group(1) in safe_names)
        span = call_arguments(views, match.end())
        if safe and span:
            checked.add(re.sub(r"\s+", "", views.code[span[0] : span[1]]))
    return checked


# Correccion - Poll: un valor ya validado con una lista permitida anclada no cuenta como entrada
def carries_input(
    code: str,
    names: set[str],
    checked: set[str] = frozenset(),
    source: re.Pattern[str] = REQUEST_INPUT,
) -> bool:
    """True if `code` holds request input, directly or through a variable from
    `input_names`, outside of `[...]` keys. Values in `checked` (`checked_values`) are
    not input any more."""
    code = blank_brackets(code)
    for value in checked:
        pattern = r"\s*\.\s*".join(re.escape(part) for part in value.split("."))
        code = re.sub(rf"(?<![\w$.]){pattern}(?![\w$])", " ", code)
    if source.search(code):
        return True
    return any(re.search(rf"(?<![\w$.]){re.escape(n)}(?![\w$])", code) for n in names - checked)


def direct_input(views: Views, start: int, end: int) -> bool:
    """The value between `start` and `end` is the input itself, not a text built from it:
    `req.body.sql`, `completion.choices[0].message.content`, or a variable declared from one
    (`const { text } = await generateText(...)`). A value passed through another call
    (`buildQuery(req.body)`) is taken to be checked."""
    value = blank_brackets(with_templates(views, start, end)).strip()
    if _starts_with_input(value):
        return True
    root = re.match(r"\(?\s*(?:await\s+)?([\w$]+)\s*(?:\)\s*)?(?:\.\s*[\w$]+\s*)*$", value)
    return root is not None and root.group(1) in _direct_names(views)


def _starts_with_input(value: str) -> bool:
    """No call of another function comes before the input: `(await llm.invoke(q)).content`."""
    match = REQUEST_INPUT.search(value)
    return match is not None and "(" not in value[: match.start()].replace("(await", "")


def _direct_names(views: Views) -> set[str]:
    key = "direct names"
    if key not in views.known:
        names: set[str] = set()
        for match in DECLARATION.finditer(with_templates(views, 0, len(views.code))):
            value = blank_brackets(match.group("value")).strip()
            if not _starts_with_input(value):
                continue
            names |= declared_names(match)
        views.known[key] = names
    return views.known[key]


def host_is_fixed(text: str, names: set[str]) -> bool:
    """A URL whose server no input chooses: `http://${server.address}:${port}/${req.params.f}`.
    Only its path can change, as with `FIXED_HOST`."""
    match = TEMPLATE_URL.match(text)
    return match is not None and not carries_input(match.group("host"), names)
