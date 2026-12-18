"""Rules for Java and Kotlin (#165), with servlets, Spring, JDBC, JPA and Hibernate.

- ZTG-JAVA-001 SQL built with a value (`"... WHERE id = " + id`, `String.format`), also in
  `createQuery` of JPA and in a `StringBuilder`.
- ZTG-JAVA-002 Input written in an HTML answer with `getWriter().print`.
- ZTG-JAVA-003 A command built with a value (`Runtime.exec`, a shell in `ProcessBuilder`).
- ZTG-JAVA-004 A file opened at a path with input.
- ZTG-JAVA-005 An address of the input opened by the server.
- ZTG-JAVA-006 Objects read with `ObjectInputStream` without a filter, `XMLDecoder`, or Jackson
  with default typing.
- ZTG-JAVA-007 An XML parser that reads external entities (`DocumentBuilderFactory` without
  `disallow-doctype-decl`).
- ZTG-JAVA-008 A trust manager or a host name check that accepts every server.
- ZTG-JAVA-009 A redirect to an address of the input (`sendRedirect`, `"redirect:" + next`).
- ZTG-JAVA-010 CSRF protection of Spring Security turned off in an application with sessions.
- ZTG-JAVA-011 (medium) Spring Security that lets anyone open every route:
  `anyRequest().permitAll()`.
- ZTG-JAVA-012 A password stored with `MessageDigest` (MD5, SHA-1, SHA-256).
- ZTG-JAVA-013 A token made with `Random` or `Math.random()`.
- ZTG-JAVA-014 An expression of the input run by `ScriptEngine`, SpEL or OGNL.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from pathlib import Path

from zero_token_guard.detectors.common.files import for_development
from zero_token_guard.detectors.common.names import is_password_name, is_unguessable_name
from zero_token_guard.detectors.languages.flow import INPUT, TEXT, Language
from zero_token_guard.detectors.languages.lexer import DOLLAR, Code, Quote, Syntax
from zero_token_guard.detectors.languages.rule import (
    AT_START,
    LanguageDetector,
    Queries,
    Setting,
    Sink,
    rules_of,
)
from zero_token_guard.findings import Severity
from zero_token_guard.rules import Rule

DETECTOR_NAME = "java"
rule = rules_of(DETECTOR_NAME, "JAVA")

SQL_RULE = rule(
    1, "SQL injection", "CWE-89", "A05",
    "use a PreparedStatement with ? and setString, or :name parameters in JPA queries",
    "SQL_Injection_Prevention_Cheat_Sheet",
)  # fmt: skip
XSS_RULE = rule(
    2, "Cross-site scripting (input written in the page)", "CWE-79", "A05",
    "write the page with a template that escapes the values, or use Encode.forHtml(value)",
    "Cross_Site_Scripting_Prevention_Cheat_Sheet",
)  # fmt: skip
COMMAND_RULE = rule(
    3, "OS command injection", "CWE-78", "A05",
    "run the program without a shell and pass each value as its own argument: "
    "new ProcessBuilder(\"convert\", name)",
    "OS_Command_Injection_Defense_Cheat_Sheet",
)  # fmt: skip
PATH_RULE = rule(
    4, "Path traversal", "CWE-22", "A01",
    "resolve the path, normalize it and check that it starts with the folder before you open it",
    "Input_Validation_Cheat_Sheet",
)  # fmt: skip
SSRF_RULE = rule(
    5, "Server-side request forgery", "CWE-918", "A01",
    "never open an address taken from the request; check its host against a list of allowed hosts",
    "Server_Side_Request_Forgery_Prevention_Cheat_Sheet",
)  # fmt: skip
DESERIALIZATION_RULE = rule(
    6, "Unsafe deserialization", "CWE-502", "A08",
    "read data with JSON into a fixed class, or give ObjectInputStream a filter that lists the "
    "allowed classes",
    "Deserialization_Cheat_Sheet",
)  # fmt: skip
XXE_RULE = rule(
    7, "XML parser that reads external entities", "CWE-611", "A02",
    "turn on the feature http://apache.org/xml/features/disallow-doctype-decl",
    "XML_External_Entity_Prevention_Cheat_Sheet",
)  # fmt: skip
TLS_RULE = rule(
    8, "TLS certificate verification disabled", "CWE-295", "A07",
    "keep the default checks; for a private CA, load it in a KeyStore and a TrustManagerFactory",
    "Transport_Layer_Security_Cheat_Sheet",
)  # fmt: skip
REDIRECT_RULE = rule(
    9, "Redirect to an address chosen by the user", "CWE-601", "A01",
    "redirect only to paths of your site, or check the host of the address against a list",
    "Unvalidated_Redirects_and_Forwards_Cheat_Sheet",
)  # fmt: skip
CSRF_RULE = rule(
    10, "CSRF protection turned off", "CWE-352", "A01",
    "keep csrf() on for an application with sessions; turn it off only for a stateless API",
    "Cross-Site_Request_Forgery_Prevention_Cheat_Sheet",
)  # fmt: skip
OPEN_ROUTES_RULE = rule(
    11, "Every route open to anyone", "CWE-862", "A01",
    "list the public routes with requestMatchers(...).permitAll() and end with "
    "anyRequest().authenticated()",
    "Authorization_Cheat_Sheet",
    Severity.MEDIUM,
)  # fmt: skip
PASSWORD_RULE = rule(
    12, "Password stored with a fast hash", "CWE-916", "A04",
    "use BCryptPasswordEncoder or Argon2PasswordEncoder of Spring Security",
    "Password_Storage_Cheat_Sheet",
)  # fmt: skip
TOKEN_RULE = rule(
    13, "Token made with a predictable generator", "CWE-338", "A04",
    "use SecureRandom to make tokens and codes",
    "Cryptographic_Storage_Cheat_Sheet",
)  # fmt: skip
EXPRESSION_RULE = rule(
    14, "Expression of the user run by the program", "CWE-917", "A05",
    "never evaluate text of the user; for SpEL, use a SimpleEvaluationContext",
    "Injection_Prevention_Cheat_Sheet",
)  # fmt: skip

JAVA_SYNTAX = Syntax(
    quotes=(
        Quote('"""', '"""'),
        Quote('"', '"', many_lines=False),
        Quote("'", "'", many_lines=False),
    )
)
KOTLIN_SYNTAX = Syntax(
    quotes=(
        Quote('"""', '"""', DOLLAR, escapes=False),
        Quote('"', '"', DOLLAR, many_lines=False),
        Quote("'", "'", many_lines=False),
    )
)
REQUEST = r"(?<![\w.])(?:request|req|httpRequest|servletRequest|httpServletRequest)\s*\.\s*"
REQUEST_INPUT = re.compile(
    rf"{REQUEST}(?:getParameter|getParameterValues|getHeader|getQueryString|getRequestURI"
    r"|getPathInfo|getInputStream|getReader)\s*\([^()]*\)(?:\s*\[[^\]]*\])?"
    r"|\bcall\s*\.\s*(?:parameters|request\s*\.\s*queryParameters)\s*\[[^\]]*\]"
    r"|\bcall\s*\.\s*receiveText\s*\(\s*\)"
)
#: Annotations of Spring that fill a parameter with the request.
SPRING_INPUT = re.compile(
    r"@(?:RequestParam|PathVariable|RequestHeader|RequestBody|CookieValue|ModelAttribute"
    r"|MatrixVariable|RequestPart)\b"
)
ROUTE = re.compile(r"@(?:Get|Post|Put|Delete|Patch|Request)Mapping\b")
ANNOTATION = re.compile(r"@[\w.]+(?:\s*\((?:[^()]|\([^()]*\))*\))?")
TEXT_TYPES = frozenset({"String", "String?", "CharSequence", "Object", "Any", "Any?", "String..."})


def java_parameter(text: str, before: str) -> tuple[str, str] | None:
    """`@RequestParam String name`, `final String name`, `HttpServletRequest request`."""
    plain = ANNOTATION.sub(" ", text).replace("final ", " ").strip()
    match = re.fullmatch(r"(?P<type>[\w.<>\[\]?, ]+?)\s+(?P<name>[A-Za-z_]\w*)", plain)
    if match is None:
        return None
    return match["name"], _kind(text, match["type"].strip(), before)


def kotlin_parameter(text: str, before: str) -> tuple[str, str] | None:
    """`@RequestParam name: String`, `val name: String = ""`."""
    plain = ANNOTATION.sub(" ", text).strip()
    match = re.fullmatch(
        r"(?:va[lr]\s+)?(?P<name>[A-Za-z_]\w*)\s*:\s*(?P<type>[\w.<>?, ]+?)\s*(?:=.*)?",
        plain,
        re.DOTALL,
    )
    if match is None:
        return None
    return match["name"], _kind(text, match["type"].strip(), before)


#: Spring turns the text into these types, or answers 400: what arrives is not text anymore.
NOT_TEXT_TYPES = re.compile(
    r"(?:int|long|short|byte|double|float|boolean|Int|Integer|Long|Short|Byte|Double|Float"
    r"|Boolean|BigDecimal|BigInteger|UUID|LocalDate|LocalDateTime|Instant)\??"
)


def _kind(text: str, kind: str, before: str) -> str:
    if NOT_TEXT_TYPES.fullmatch(kind):
        return ""
    if SPRING_INPUT.search(text):
        return INPUT
    if kind in TEXT_TYPES:
        if ROUTE.search(before):
            return INPUT
        # Only the class itself calls a private function: its text is usually fixed.
        return "" if re.search(r"\bprivate\b", before) else TEXT
    return ""


SAME_TEXT = re.compile(
    r"\b(?:String\s*\.\s*(?:valueOf|join|format)|URLDecoder\s*\.\s*decode"
    r"|Paths\s*\.\s*get|Path\s*\.\s*of|URI\s*\.\s*create|new\s+(?:File|URL|URI|String))\s*(?=\()"
)
#: The result of these methods is not the text: `name.length()`, `name.replace("'", "")`.
OTHER_VALUE = re.compile(
    r"\b[A-Za-z_]\w*\s*\.\s*(?:length|size|isEmpty|isBlank|equals\w*|matches|contains"
    r"|startsWith|endsWith|hashCode|replace\w*|indexOf|compareTo\w*)\s*(?=\()"
)
CHECK = re.compile(
    r"allow|valid|safe|trust|permit|authoriz|same|whitelist|check|verif|block|deny|inside"
    r"|within|contains|matches|startsWith|equals|normalize|\bcase\b",
    re.IGNORECASE,
)
ASSIGN = re.compile(
    r"(?<![\w.])(?P<names>[A-Za-z_]\w*)(?:\s*:\s*[\w.<>?]+)?\s*(?P<op>\+=|=(?![=>]))\s*"
)
NOT_A_TYPE = r"(?!return\b|new\b|throw\b|else\b|case\b|yield\b|await\b|in\b|is\b|as\b)"
NOT_A_NAME = r"(?!if\b|for\b|while\b|switch\b|catch\b|synchronized\b|return\b|new\b|else\b|try\b)"
JAVA_FUNCTION = re.compile(
    rf"(?<![\w.]){NOT_A_TYPE}[\w.<>\[\]?]+(?:<[^()<>;]*>)?\s+{NOT_A_NAME}(?P<name>[A-Za-z_]\w*)\s*\("
)
KOTLIN_FUNCTION = re.compile(r"\bfun\s+(?:<[^>]*>\s*)?(?:[\w.]+\.)?(?P<name>\w+)\s*\(")

JAVA = Language(
    syntax=JAVA_SYNTAX,
    input=REQUEST_INPUT,
    assign=ASSIGN,
    function=JAVA_FUNCTION,
    parameter=java_parameter,
    same_text=SAME_TEXT,
    other_value=OTHER_VALUE,
    cast=re.compile(r"\(\s*(?:int|long|short|byte|double|float|boolean)\s*\)\s*\w+"),
    check=CHECK,
)
KOTLIN = Language(
    syntax=KOTLIN_SYNTAX,
    input=REQUEST_INPUT,
    assign=ASSIGN,
    function=KOTLIN_FUNCTION,
    parameter=kotlin_parameter,
    same_text=SAME_TEXT,
    other_value=OTHER_VALUE,
    condition=re.compile(r"\b(?:if|while|when)\s*\("),
    check=CHECK,
    line_ends=True,
)

SHELL = re.compile(
    r'''^\s*(?:new\s+String\s*\[\s*\]\s*\{\s*)?"(?:/bin/|/usr/bin/)?(?:ba|z)?sh"\s*,\s*"-c"'''
    r'''|^\s*(?:new\s+String\s*\[\s*\]\s*\{\s*)?"cmd(?:\.exe)?"\s*,\s*"/[cC]"'''
)
XML_FACTORY = re.compile(
    r"\b(?:DocumentBuilderFactory|SAXParserFactory|XMLInputFactory)\s*\.\s*new(?:Default)?"
    r"(?:Instance|Factory)\s*\("
)
XML_PROTECTION = re.compile(
    r"disallow-doctype-decl|external-general-entities|ACCESS_EXTERNAL_DTD|SUPPORT_DTD"
    r"|IS_SUPPORTING_EXTERNAL_ENTITIES|FEATURE_SECURE_PROCESSING|setExpandEntityReferences"
)
TRUST_ALL = re.compile(
    r"\bvoid\s+checkServerTrusted\s*\([^()]*\)\s*(?:throws\s+[\w.,\s]+)?\{\s*\}"
    r"|\bfun\s+checkServerTrusted\s*\([^()]*\)\s*(?::\s*Unit\s*)?\{\s*\}"
    r"|\bboolean\s+verify\s*\(\s*String\s+\w+\s*,\s*SSLSession\s+\w+\s*\)\s*\{\s*return\s+true\s*;"
    r"|\bNoopHostnameVerifier\b|ALLOW_ALL_HOSTNAME_VERIFIER"
)
#: `(host, session) -> true`, only after a word of TLS: other lambdas may accept everything.
TRUST_LAMBDA = re.compile(r"\(\s*\w+\s*,\s*\w+\s*\)\s*->\s*true\b")
TLS_WORD = re.compile(r"hostname|trust|ssl|tls|certificate", re.IGNORECASE)
#: A login of the browser keeps a session cookie: CSRF protection matters only there.
SESSION_LOGIN = re.compile(r"\b(?:formLogin|oauth2Login|rememberMe|loginPage|loginProcessingUrl)\b")
CSRF_OFF = re.compile(
    r"\bcsrf\s*\(\s*\)\s*\.\s*disable\s*\(|\bcsrf\s*\(\s*(?:\w+\s*->\s*\w+\s*\.\s*disable\s*\(\s*\)"
    r"|AbstractHttpConfigurer\s*::\s*disable|\{\s*(?:it\s*\.\s*)?disable\s*\(\s*\)\s*\})"
)
STATELESS = re.compile(
    r"SessionCreationPolicy\s*\.\s*STATELESS|oauth2ResourceServer|httpBasic|jwt", re.IGNORECASE
)
PASSWORD_HASH = re.compile(
    r"\.\s*(?:digest|update)\s*\(\s*(?P<value>[\w.]+?)(?:\s*\.\s*getBytes\s*\([^()]*\))?\s*\)"
)
FAST_DIGEST = re.compile(
    r"""MessageDigest\s*\.\s*getInstance\s*\(\s*"(?:MD5|SHA-?1|SHA-?256|SHA-?512)\"""",
    re.IGNORECASE,
)
WEAK_RANDOM = re.compile(
    r"\bnew\s+Random\s*\(|\bMath\s*\.\s*random\s*\(|\bThreadLocalRandom\s*\.\s*current\s*\("
)


class JavaRulesDetector(LanguageDetector):
    name = DETECTOR_NAME
    extensions = frozenset({".java", ".kt", ".kts"})
    language = JAVA
    queries = Queries(
        SQL_RULE,
        formats=re.compile(r"\bString\s*\.\s*format\s*\($"),
        pieces=re.compile(r"\.\s*(?:createQuery|createNativeQuery|createSQLQuery)\s*\("),
        adds=re.compile(r"\b(?P<name>[A-Za-z_]\w*)\s*\.\s*append\s*\("),
        message=re.compile(
            r"(?:Exception|Error|log\w*\s*\.\s*\w+|LOG\w*\s*\.\s*\w+|print\w*|assert\w*)\s*\($"
        ),
    )
    sinks = (
        Sink(
            SQL_RULE,
            re.compile(
                r"(?<!\bsuper)(?<!\bthis)\.\s*(?:executeQuery|executeUpdate|executeLargeUpdate"
                r"|execute|addBatch"
                r"|prepareStatement|prepareCall|queryForObject|queryForList|queryForMap"
                r"|queryForRowSet)\s*\("
            ),
        ),
        Sink(
            XSS_RULE,
            re.compile(r"\bgetWriter\s*\(\s*\)\s*\.\s*(?:print|println|write|printf|append)\s*\("),
            None,
        ),
        Sink(COMMAND_RULE, re.compile(r"\.\s*exec\s*\("), with_text=True, unless=SHELL),
        Sink(
            COMMAND_RULE,
            re.compile(r"\bnew\s+ProcessBuilder\s*\(|\.\s*exec\s*\("),
            None,
            with_text=True,
            only_if=SHELL,
        ),
        Sink(
            PATH_RULE,
            re.compile(
                r"\bnew\s+(?:File|FileInputStream|FileOutputStream|FileReader|FileWriter"
                r"|RandomAccessFile)\s*\(|\b(?:Paths\s*\.\s*get|Path\s*\.\s*of)\s*\("
                r"|\bFiles\s*\.\s*(?:readAllBytes|readAllLines|readString|newInputStream"
                r"|newOutputStream|newBufferedReader|write|writeString|delete|deleteIfExists"
                r"|copy|move|lines)\s*\("
            ),
            None,
        ),
        Sink(
            SSRF_RULE,
            re.compile(
                r"\bnew\s+URL\s*\(|\.\s*(?:getForObject|getForEntity"
                r"|postForObject|postForEntity|exchange)\s*\(|\bnew\s+Http(?:Get|Post)\s*\("
            ),
            where=AT_START,
        ),
        Sink(REDIRECT_RULE, re.compile(r"\.\s*(?:sendRedirect|location)\s*\("), where=AT_START),
        Sink(
            REDIRECT_RULE,
            re.compile(r"\breturn\b\s*"),
            where=AT_START,
            only_if=re.compile(r'^\s*"redirect:'),
        ),
        Sink(
            EXPRESSION_RULE,
            re.compile(
                r"\.\s*(?:parseExpression|eval)\s*\(|\bOgnl\s*\.\s*(?:getValue|parseExpression)\s*\("
            ),
        ),
    )
    settings = (
        Setting(DESERIALIZATION_RULE, re.compile(r"\bnew\s+XMLDecoder\s*\(")),
        Setting(
            DESERIALIZATION_RULE,
            # SecurityJackson2Modules.enableDefaultTyping accepts only the classes of Spring.
            re.compile(
                r"(?<!SecurityJackson2Modules)\.\s*(?:enableDefaultTyping|activateDefaultTyping)\s*\("
            ),
        ),
        Setting(OPEN_ROUTES_RULE, re.compile(r"\banyRequest\s*\(\s*\)\s*\.\s*permitAll\s*\(")),
    )

    def language_for(self, path: Path) -> Language:
        return KOTLIN if path.suffix.casefold() in {".kt", ".kts"} else JAVA

    def more(self, code: Code) -> Iterator[tuple[Rule, int]]:
        development = for_development(code.path)
        if (
            not development
            and "ObjectInputStream" in code.code
            and not re.search(
                r"ObjectInputFilter|setObjectInputFilter|resolveClass|ValidatingObjectInputStream",
                code.code,
            )
        ):
            for match in re.finditer(r"\bnew\s+ObjectInputStream\s*\(", code.code):
                yield DESERIALIZATION_RULE, match.start()
        if not development and not XML_PROTECTION.search(code.text):
            for match in XML_FACTORY.finditer(code.code):
                yield XXE_RULE, match.start()
        if not development:
            for match in TRUST_ALL.finditer(code.code):
                line = code.code[code.code.rfind("\n", 0, match.start()) + 1 : match.start()]
                if not line.lstrip().startswith("import"):
                    yield TLS_RULE, match.start()
            for match in TRUST_LAMBDA.finditer(code.code):
                if TLS_WORD.search(code.code[max(0, match.start() - 120) : match.start()]):
                    yield TLS_RULE, match.start()
            if SESSION_LOGIN.search(code.code) and not STATELESS.search(code.text):
                for match in CSRF_OFF.finditer(code.code):
                    yield CSRF_RULE, match.start()
        if FAST_DIGEST.search(code.text):
            for match in PASSWORD_HASH.finditer(code.text):
                if is_password_name(match.group("value").rsplit(".", 1)[-1]):
                    yield PASSWORD_RULE, match.start()
        if not development:
            for match in WEAK_RANDOM.finditer(code.code):
                line = code.code[code.code.rfind("\n", 0, match.start()) + 1 : match.start()]
                name = re.search(r"(\w+)\s*=(?!=)[^=]*$", line)
                function = JAVA_FUNCTION.findall(
                    code.code[max(0, match.start() - 3000) : match.start()]
                )
                function += KOTLIN_FUNCTION.findall(
                    code.code[max(0, match.start() - 3000) : match.start()]
                )
                names = ([name.group(1)] if name else []) + function[-1:]
                if any(is_unguessable_name(found) for found in names):
                    yield TOKEN_RULE, match.start()
