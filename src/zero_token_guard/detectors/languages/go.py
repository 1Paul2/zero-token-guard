"""Rules for Go (#164), with net/http, gin, echo, fiber, chi, gorilla/mux and GORM.

- ZTG-GO-001 SQL built with a value: `"... WHERE id = " + id` or `fmt.Sprintf` in `Query`,
  `QueryRow`, `Exec` and their `Context` versions, and in `Where`, `Order` and `Raw` of GORM.
- ZTG-GO-002 Input written in an HTML answer (`fmt.Fprintf(w, "<p>%s</p>", name)`), or marked
  as safe HTML with `template.HTML`.
- ZTG-GO-003 A shell that runs a command built with a value (`exec.Command("sh", "-c", ...)`),
  or a program chosen by the input.
- ZTG-GO-004 A file read, written, deleted or sent at a path with input.
- ZTG-GO-005 An address of the input opened by the server.
- ZTG-GO-006 `InsecureSkipVerify: true`.
- ZTG-GO-007 A redirect to an address of the input.
- ZTG-GO-008 HTML pages made with `text/template`, which does not escape the values.
- ZTG-GO-009 A token made with `math/rand`.
- ZTG-GO-010 A password stored with `md5`, `sha1` or `sha256`.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from zero_token_guard.detectors.common.files import for_development
from zero_token_guard.detectors.common.names import is_password_name, is_unguessable_name
from zero_token_guard.detectors.languages.flow import TEXT, Language
from zero_token_guard.detectors.languages.lexer import Code, Quote, Syntax
from zero_token_guard.detectors.languages.rule import (
    AT_START,
    LanguageDetector,
    Queries,
    Sink,
    rules_of,
)
from zero_token_guard.rules import Rule

DETECTOR_NAME = "go"
rule = rules_of(DETECTOR_NAME, "GO")

SQL_RULE = rule(
    1, "SQL injection", "CWE-89", "A05",
    "use placeholders: db.Query(\"... WHERE id = $1\", id), or ? in MySQL and SQLite",
    "SQL_Injection_Prevention_Cheat_Sheet",
)  # fmt: skip
XSS_RULE = rule(
    2, "Cross-site scripting (input written in the page)", "CWE-79", "A05",
    "write the page with html/template, or escape the value with html.EscapeString",
    "Cross_Site_Scripting_Prevention_Cheat_Sheet",
)  # fmt: skip
COMMAND_RULE = rule(
    3, "OS command injection", "CWE-78", "A05",
    "run the program without a shell and pass each value as its own argument: "
    "exec.Command(\"convert\", name)",
    "OS_Command_Injection_Defense_Cheat_Sheet",
)  # fmt: skip
PATH_RULE = rule(
    4, "Path traversal", "CWE-22", "A01",
    "keep only filepath.Base(name), or open the file with os.Root, which stays in its folder",
    "Input_Validation_Cheat_Sheet",
)  # fmt: skip
SSRF_RULE = rule(
    5, "Server-side request forgery", "CWE-918", "A01",
    "never open an address taken from the request; check its host against a list of allowed hosts",
    "Server_Side_Request_Forgery_Prevention_Cheat_Sheet",
)  # fmt: skip
TLS_RULE = rule(
    6, "TLS certificate verification disabled", "CWE-295", "A07",
    "remove InsecureSkipVerify; for a private CA, add its certificate to RootCAs",
    "Transport_Layer_Security_Cheat_Sheet",
)  # fmt: skip
REDIRECT_RULE = rule(
    7, "Redirect to an address chosen by the user", "CWE-601", "A01",
    "redirect only to paths of your site, or check the host of the address against a list",
    "Unvalidated_Redirects_and_Forwards_Cheat_Sheet",
)  # fmt: skip
TEMPLATE_RULE = rule(
    8, "HTML page made with text/template", "CWE-79", "A05",
    "import html/template, which escapes every value it puts in the page",
    "Cross_Site_Scripting_Prevention_Cheat_Sheet",
)  # fmt: skip
TOKEN_RULE = rule(
    9, "Token made with a predictable generator", "CWE-338", "A04",
    "use crypto/rand: rand.Read(b), or rand.Text() since Go 1.24",
    "Cryptographic_Storage_Cheat_Sheet",
)  # fmt: skip
PASSWORD_RULE = rule(
    10, "Password stored with a fast hash", "CWE-916", "A04",
    "use bcrypt.GenerateFromPassword or argon2.IDKey from golang.org/x/crypto",
    "Password_Storage_Cheat_Sheet",
)  # fmt: skip

SYNTAX = Syntax(
    quotes=(
        Quote('"', '"', many_lines=False),
        Quote("`", "`", escapes=False),
        Quote("'", "'", many_lines=False),
    )
)
REQUEST = r"(?<![\w.])(?:r|req|request|httpReq)\s*\.\s*"
CONTEXT = r"(?<![\w.])(?:c|ctx|context)\s*\.\s*"
#: net/http, chi, gorilla/mux, gin, echo and fiber.
INPUT = re.compile(
    rf"{REQUEST}(?:URL\s*\.\s*Query\s*\(\s*\)\s*(?:\.\s*Get\s*\([^()]*\)|\[[^\]]*\])"
    r"|(?:Form|PostForm|Header)\s*\.\s*Get\s*\([^()]*\)|(?:Form|PostForm)\s*\[[^\]]*\]"
    r"|(?:FormValue|PostFormValue|PathValue)\s*\([^()]*\)|URL\s*\.\s*(?:Path|RawQuery)\b|Body\b)"
    r"|\bmux\s*\.\s*Vars\s*\([^()]*\)\s*\[[^\]]*\]|\bchi\s*\.\s*URLParam\s*\([^()]*\)"
    rf"|{CONTEXT}(?:Query|DefaultQuery|PostForm|DefaultPostForm|Param|Params|QueryParam"
    r"|FormValue|GetHeader|Cookie)\s*\(\s*\"[^()]*\)"
)
PARAMETER = re.compile(r"^(?P<name>[A-Za-z_]\w*)(?:\s+(?P<type>\S.*))?$", re.DOTALL)


def parameter(text: str, _before: str) -> tuple[str, str] | None:
    match = PARAMETER.match(text)
    if match is None:
        return None
    kind = TEXT if (match["type"] or "").strip() in {"string", "...string", "[]string"} else ""
    return match["name"], kind


GO_LANGUAGE = Language(
    syntax=SYNTAX,
    input=INPUT,
    assign=re.compile(
        r"(?<![\w.])(?:var\s+)?(?P<names>[A-Za-z_]\w*(?:\s*,\s*[A-Za-z_]\w*)*)"
        r"(?:\s+[\w.\[\]*]+)?\s*(?P<op>:=|\+=|=(?!=))\s*"
    ),
    function=re.compile(r"\bfunc\s*(?:\([^()]*\)\s*)?(?P<name>[A-Za-z_]\w*)?\s*(?:\[[^\]]*\])?\("),
    parameter=parameter,
    same_text=re.compile(
        r"(?:\[\]byte|\b(?:strings\s*\.\s*(?:TrimSpace|Trim\w*|ToLower|ToUpper|Join|Replace\w*)"
        r"|fmt\s*\.\s*Sprint[fl]?|(?:io|ioutil)\s*\.\s*ReadAll|url\s*\.\s*(?:Query|Path)Unescape"
        r"|(?:file)?path\s*\.\s*Join"
        r"|string))\s*(?=\()"
    ),
    other_value=re.compile(r"\b[A-Za-z_]\w*\s*\.\s*(?:Len|Size)\s*\(\s*\)"),
    condition=re.compile(r"\b(?:if|switch)\b"),
    check=re.compile(
        r"allow|valid|safe|trust|permit|authoriz|same|whitelist|check|verif|block|deny|inside"
        r"|within|Contains|HasPrefix|MatchString|IsLocal|\bcase\b",
        re.IGNORECASE,
    ),
    fill=re.compile(
        r"(?:\bjson\s*\.\s*NewDecoder\s*\([^()]*\)\s*\.\s*Decode|\b(?:c|ctx)\s*\.\s*"
        r"(?:Should)?Bind(?:JSON|Query|Uri|Header)?|\b(?:c|ctx)\s*\.\s*BodyParser)\s*\(\s*&"
        r"(?P<names>[A-Za-z_]\w*)\s*\)"
        r"|\b(?:json|xml)\s*\.\s*Unmarshal\s*\(\s*(?P<source>[A-Za-z_]\w*)\s*,\s*&(?P<names2>\w+)"
    ),
    line_ends=True,
)

DATABASE = r"\.\s*(?:Query|QueryRow|Exec|Prepare|Raw)(?:x)?\s*\("
SHELL = re.compile(
    r'''^\s*(?:\w+\s*,\s*)?"(?:/bin/|/usr/bin/)?(?:ba|z)?sh"\s*,\s*"-c"|^\s*(?:\w+\s*,\s*)?"cmd(?:\.exe)?"\s*,\s*"/[cC]"'''
)
PASSWORD_HASH = re.compile(
    r"\b(?:md5|sha1|sha256|sha512)\s*\.\s*Sum(?:256|512)?\s*\(\s*\[\]byte\s*\(\s*"
    r"(?P<value>[\w.]+)\s*(?:\+[^()]*)?\)\s*\)"
)
WEAK_RANDOM = re.compile(
    r"\brand\s*\.\s*(?:Intn|Int31n|Int63n|Int|Int31|Int63|Read|Uint32|Uint64)\s*\("
)
TEXT_TEMPLATE = re.compile(r'''"text/template"''')


# Correccion - Poll: Go solo se revisaba por secretos y datos personales (#164)
class GoRulesDetector(LanguageDetector):
    name = DETECTOR_NAME
    extensions = frozenset({".go"})
    language = GO_LANGUAGE
    queries = Queries(
        SQL_RULE,
        formats=re.compile(r"\bfmt\s*\.\s*Sprintf\s*\($"),
        pieces=re.compile(r"\.\s*(?:Where|Or|Not|Order|Group|Having|Joins)\s*\("),
        adds=re.compile(r"\b(?P<name>[A-Za-z_]\w*)\s*\.\s*WriteString\s*\("),
        message=re.compile(
            r"(?:Errorf|Error|New|Print\w*|Fatal\w*|Panic\w*|Info\w*|Debug\w*|Warn\w*|Log\w*)"
            r"\s*\($"
        ),
    )
    sinks = (
        Sink(SQL_RULE, re.compile(DATABASE)),
        Sink(SQL_RULE, re.compile(r"\.\s*(?:Query|QueryRow|Exec|Prepare)(?:x)?Context\s*\("), 1),
        Sink(
            XSS_RULE,
            re.compile(
                r"\bfmt\s*\.\s*Fprint(?:f|ln)?\s*\(\s*w\s*,|\bw\s*\.\s*Write\s*\("
                r"|\bio\s*\.\s*WriteString\s*\(\s*w\s*,"
            ),
            None,
            only_if=re.compile(r"<[a-zA-Z][a-zA-Z0-9]*[\s>/]"),
        ),
        Sink(XSS_RULE, re.compile(r"\btemplate\s*\.\s*HTML\s*\(")),
        Sink(
            COMMAND_RULE,
            re.compile(r"\bexec\s*\.\s*Command(?:Context)?\s*\("),
            None,
            with_text=True,
            only_if=SHELL,
        ),
        Sink(COMMAND_RULE, re.compile(r"\bexec\s*\.\s*Command\s*\("), unless=SHELL),
        Sink(
            PATH_RULE,
            re.compile(
                r"\b(?:os|ioutil)\s*\.\s*(?:Open|OpenFile|ReadFile|WriteFile|Create|Remove"
                r"|RemoveAll|ReadDir|Mkdir|MkdirAll)\s*\("
                r"|(?<![\w.])(?:c|ctx)\s*\.\s*(?:File|FileAttachment|SendFile|Attachment)\s*\("
            ),
        ),
        Sink(PATH_RULE, re.compile(r"\bhttp\s*\.\s*ServeFile\s*\("), 2),
        Sink(
            SSRF_RULE,
            re.compile(
                r"\bhttp\s*\.\s*(?:Get|Head|Post|PostForm)\s*\(|\b\w*[cC]lient\s*\.\s*(?:Get|Head|Post)\s*\("
            ),
            where=AT_START,
        ),
        Sink(SSRF_RULE, re.compile(r"\bhttp\s*\.\s*NewRequest\s*\("), 1, AT_START),
        Sink(SSRF_RULE, re.compile(r"\bhttp\s*\.\s*NewRequestWithContext\s*\("), 2, AT_START),
        Sink(REDIRECT_RULE, re.compile(r"\bhttp\s*\.\s*Redirect\s*\("), 2, AT_START),
        Sink(REDIRECT_RULE, re.compile(r"(?<![\w.])(?:c|ctx)\s*\.\s*Redirect\s*\("), 1, AT_START),
    )

    def more(self, code: Code) -> Iterator[tuple[Rule, int]]:
        if not for_development(code.path):
            for match in re.finditer(r"\bInsecureSkipVerify\s*:\s*true\b", code.code):
                yield TLS_RULE, match.start()
        template = TEXT_TEMPLATE.search(code.text)
        if (
            template
            and '"html/template"' not in code.text
            and re.search(r"\.\s*Execute(?:Template)?\s*\(\s*w\b", code.code)
        ):
            yield TEMPLATE_RULE, template.start()
        for match in PASSWORD_HASH.finditer(code.text):
            if is_password_name(match.group("value").rsplit(".", 1)[-1]):
                yield PASSWORD_RULE, match.start()
        if re.search(r'''"math/rand(?:/v2)?"''', code.text) and not for_development(code.path):
            for match in WEAK_RANDOM.finditer(code.code):
                line = code.code[code.code.rfind("\n", 0, match.start()) + 1 : match.start()]
                name = re.search(r"(\w+)(?:\[[^\]]*\])?\s*:?=(?!=)[^=]*$", line)
                function = re.findall(
                    r"\bfunc\s*(?:\([^()]*\)\s*)?(\w+)", code.code[: match.start()]
                )
                names = [name.group(1)] if name else []
                names += function[-1:]
                if any(is_unguessable_name(found) for found in names):
                    yield TOKEN_RULE, match.start()
