"""Rules for C# (#165), with ASP.NET Core, Entity Framework, Dapper and ADO.NET.

- ZTG-CS-001 SQL built with a value (`"... WHERE id = " + id`, `$"... {id}"`) in `SqlCommand`,
  `FromSqlRaw`, `ExecuteSqlRaw` and Dapper. `FromSqlInterpolated` turns the values into
  parameters, and is not reported.
- ZTG-CS-002 Input written in a page without escaping: `new HtmlString(...)`, or
  `Content(..., "text/html")`.
- ZTG-CS-003 A command built with a value (`Process.Start("cmd.exe", "/c " + name)`).
- ZTG-CS-004 A file opened at a path with input.
- ZTG-CS-005 An address of the input opened by the server.
- ZTG-CS-006 `BinaryFormatter` and the other formatters that create any type, Json.NET with
  `TypeNameHandling` other than `None`, and an `XmlSerializer` of a type named by a text.
- ZTG-CS-007 An XML reader that loads external entities with `XmlUrlResolver`. Without a
  resolver, which is the default since .NET Framework 4.5.2, `DtdProcessing.Parse` reads no
  file.
- ZTG-CS-008 A certificate check that accepts every server.
- ZTG-CS-009 A redirect to an address of the input (`Redirect`, not `LocalRedirect`).
- ZTG-CS-010 A password stored with MD5, SHA-1 or SHA-256.
- ZTG-CS-011 A token made with `System.Random`.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from zero_token_guard.detectors.common.files import for_development
from zero_token_guard.detectors.common.names import is_password_name, is_unguessable_name
from zero_token_guard.detectors.languages.flow import INPUT, TEXT, Language
from zero_token_guard.detectors.languages.lexer import BRACE, Code, Quote, Syntax
from zero_token_guard.detectors.languages.rule import (
    AT_START,
    LanguageDetector,
    Queries,
    Setting,
    Sink,
    rules_of,
)
from zero_token_guard.rules import Rule

DETECTOR_NAME = "csharp"
rule = rules_of(DETECTOR_NAME, "CS")

SQL_RULE = rule(
    1, "SQL injection", "CWE-89", "A05",
    "use parameters: command.Parameters.AddWithValue(\"@id\", id), or FromSqlInterpolated",
    "SQL_Injection_Prevention_Cheat_Sheet",
)  # fmt: skip
XSS_RULE = rule(
    2, "Cross-site scripting (input written in the page)", "CWE-79", "A05",
    "let Razor escape the value, or encode it with HtmlEncoder.Default.Encode(value)",
    "Cross_Site_Scripting_Prevention_Cheat_Sheet",
)  # fmt: skip
COMMAND_RULE = rule(
    3, "OS command injection", "CWE-78", "A05",
    "run the program itself, not cmd.exe or a shell, and add each value to ArgumentList",
    "OS_Command_Injection_Defense_Cheat_Sheet",
)  # fmt: skip
PATH_RULE = rule(
    4, "Path traversal", "CWE-22", "A01",
    "keep only Path.GetFileName(name), and check that Path.GetFullPath stays inside of the folder",
    "Input_Validation_Cheat_Sheet",
)  # fmt: skip
SSRF_RULE = rule(
    5, "Server-side request forgery", "CWE-918", "A01",
    "never open an address taken from the request; check its host against a list of allowed hosts",
    "Server_Side_Request_Forgery_Prevention_Cheat_Sheet",
)  # fmt: skip
DESERIALIZATION_RULE = rule(
    6, "Unsafe deserialization", "CWE-502", "A08",
    "use System.Text.Json into a fixed class; keep TypeNameHandling.None in Json.NET",
    "Deserialization_Cheat_Sheet",
)  # fmt: skip
XXE_RULE = rule(
    7, "XML parser that reads external entities", "CWE-611", "A02",
    "keep DtdProcessing.Prohibit and XmlResolver = null",
    "XML_External_Entity_Prevention_Cheat_Sheet",
)  # fmt: skip
TLS_RULE = rule(
    8, "TLS certificate verification disabled", "CWE-295", "A07",
    "remove the callback that returns true; for a private CA, check the chain against it",
    "Transport_Layer_Security_Cheat_Sheet",
)  # fmt: skip
REDIRECT_RULE = rule(
    9, "Redirect to an address chosen by the user", "CWE-601", "A01",
    "use LocalRedirect, or check the address with Url.IsLocalUrl first",
    "Unvalidated_Redirects_and_Forwards_Cheat_Sheet",
)  # fmt: skip
PASSWORD_RULE = rule(
    10, "Password stored with a fast hash", "CWE-916", "A04",
    "use PasswordHasher<TUser> of ASP.NET Core Identity, or Rfc2898DeriveBytes.Pbkdf2",
    "Password_Storage_Cheat_Sheet",
)  # fmt: skip
TOKEN_RULE = rule(
    11, "Token made with a predictable generator", "CWE-338", "A04",
    "use RandomNumberGenerator.GetBytes or RandomNumberGenerator.GetInt32",
    "Cryptographic_Storage_Cheat_Sheet",
)  # fmt: skip

SYNTAX = Syntax(
    quotes=(
        Quote('$"""', '"""', BRACE, escapes=False),
        Quote('"""', '"""', escapes=False),
        Quote('$@"', '"', BRACE, escapes=False, doubled=True),
        Quote('@$"', '"', BRACE, escapes=False, doubled=True),
        Quote('@"', '"', escapes=False, doubled=True),
        Quote('$"', '"', BRACE, many_lines=False),
        Quote('"', '"', many_lines=False),
        Quote("'", "'", many_lines=False),
    )
)
REQUEST_INPUT = re.compile(
    r"(?<![\w.])(?:HttpContext\s*\.\s*|context\s*\.\s*)?Request\s*\.\s*(?:Query|Form|Cookies"
    r"|Headers|QueryString|Params|RouteValues)\s*\[[^\]]*\]"
    r"|(?<![\w.])(?:HttpContext\s*\.\s*)?Request\s*\[[^\]]*\]"
    r"|(?<![\w.])(?:HttpContext\s*\.\s*)?Request\s*\.\s*(?:Path|QueryString)\b(?!\s*\[)"
)
FROM_REQUEST = re.compile(r"\[\s*From(?:Query|Body|Route|Form|Header)\b")
ACTION = re.compile(
    r"\[\s*(?:Http(?:Get|Post|Put|Delete|Patch)|Route)\b|\bMap(?:Get|Post|Put|Delete|Patch)\b"
)
TEXT_TYPES = frozenset({"string", "string?", "object", "String", "dynamic"})
#: ASP.NET turns the text into these types, or answers 400.
NOT_TEXT_TYPES = (
    r"(?:int|long|short|byte|uint|ulong|double|float|decimal|bool|Guid|DateTime|DateOnly"
    r"|DateTimeOffset|Int32|Int64)\??"
)


def parameter(text: str, before: str) -> tuple[str, str] | None:
    """`[FromQuery] string name`, `string name = null`, `int id`."""
    plain = re.sub(r"\[[^\]]*\]", " ", text).split("=")[0].strip()
    plain = re.sub(r"^(?:this|params|ref|out|in)\s+", "", plain)
    match = re.fullmatch(r"(?P<type>[\w.<>\[\]?, ]+?)\s+(?P<name>@?[A-Za-z_]\w*)", plain)
    if match is None:
        return None
    if re.fullmatch(NOT_TEXT_TYPES, match["type"].strip()):
        return match["name"], ""
    if FROM_REQUEST.search(text):
        return match["name"], INPUT
    if match["type"].strip() in TEXT_TYPES:
        return match["name"], INPUT if ACTION.search(before) else TEXT
    return match["name"], ""


NOT_A_TYPE = r"(?!return\b|new\b|throw\b|else\b|case\b|await\b|in\b|is\b|as\b|out\b|ref\b|using\b)"
NOT_A_NAME = (
    r"(?!if\b|for\b|foreach\b|while\b|switch\b|catch\b|lock\b|using\b|fixed\b|return\b"
    r"|new\b|nameof\b|typeof\b|sizeof\b|default\b)"
)
FUNCTION = re.compile(
    rf"(?<![\w.]){NOT_A_TYPE}[\w.<>\[\]?]+(?:<[^()<>;]*>)?\s+{NOT_A_NAME}(?P<name>[A-Za-z_]\w*)"
    r"\s*(?:<[^()<>;]*>)?\s*\("
    r"|\bMap(?:Get|Post|Put|Delete|Patch)\s*\(\s*\"[^\"]*\"\s*,\s*(?:async\s+)?\("
)
CSHARP = Language(
    syntax=SYNTAX,
    input=REQUEST_INPUT,
    assign=re.compile(r"(?<![\w.])(?P<names>@?[A-Za-z_]\w*)\s*(?P<op>\+=|=(?![=>]))\s*"),
    function=FUNCTION,
    parameter=parameter,
    word=re.compile(r"(?<![\w.])@?[A-Za-z_]\w*"),
    same_text=re.compile(
        r"\b(?:string\s*\.\s*(?:Format|Join|Concat)|String\s*\.\s*(?:Format|Join|Concat)"
        r"|Path\s*\.\s*Combine|Path\s*\.\s*Join|WebUtility\s*\.\s*UrlDecode|HttpUtility\s*\.\s*UrlDecode"
        r"|new\s+Uri)\s*(?=\()"
    ),
    other_value=re.compile(
        r"\b[A-Za-z_]\w*\s*\.\s*(?:Length|Count|Any|Equals|Contains|StartsWith|EndsWith|Replace"
        r"|IndexOf|CompareTo|GetHashCode)\b"
    ),
    cast=re.compile(r"\(\s*(?:int|long|short|byte|double|float|decimal|bool|Guid)\s*\)\s*\w+"),
    check=re.compile(
        r"allow|valid|safe|trust|permit|authoriz|same|whitelist|check|verif|block|deny|inside"
        r"|within|Contains|IsMatch|StartsWith|Equals|IsLocalUrl|TryParse|\bcase\b",
        re.IGNORECASE,
    ),
)
SHELL = re.compile(
    r'''^\s*@?"(?:cmd(?:\.exe)?|/bin/(?:ba)?sh|bash|sh|powershell(?:\.exe)?|pwsh)"''', re.IGNORECASE
)
FORMATTERS = re.compile(
    r"\b(?:BinaryFormatter|SoapFormatter|NetDataContractSerializer|LosFormatter"
    r"|ObjectStateFormatter)\b"
    r"|\bTypeNameHandling\s*=\s*TypeNameHandling\s*\.\s*(?:All|Auto|Objects|Arrays)\b"
    r"|\bnew\s+(?:XmlSerializer|DataContractSerializer|DataContractJsonSerializer)\s*\(\s*Type\s*\.\s*GetType\s*\("
)
XXE = re.compile(r"\bXmlResolver\s*=\s*new\s+XmlUrlResolver\b|\bProhibitDtd\s*=\s*false\b")
TRUST_ALL = re.compile(
    r"\b(?:ServerCertificateCustomValidationCallback|ServerCertificateValidationCallback"
    r"|RemoteCertificateValidationCallback)\s*(?:\+?=)\s*(?:\([^()]*\)|\w+)\s*=>\s*true\b"
    r"|\bDangerousAcceptAnyServerCertificateValidator\b"
)
PASSWORD_HASH = re.compile(
    r"\b(?:MD5|SHA1|SHA256|SHA512)\s*\.\s*HashData\s*\(|\.\s*ComputeHash\s*\("
)
WEAK_RANDOM = re.compile(r"\bnew\s+Random\s*\(|\bRandom\s*\.\s*Shared\b")


class CSharpRulesDetector(LanguageDetector):
    name = DETECTOR_NAME
    extensions = frozenset({".cs"})
    language = CSHARP
    queries = Queries(
        SQL_RULE,
        formats=re.compile(r"\b[sS]tring\s*\.\s*Format\s*\($"),
        adds=re.compile(r"\b(?P<name>[A-Za-z_]\w*)\s*\.\s*(?:Append|AppendLine)\s*\("),
        # Text for people, and calls that turn the values into parameters.
        message=re.compile(
            r"(?:Exception|Log\w*|Write\w*|Assert\w*|FromSqlInterpolated\w*|ExecuteSqlInterpolated\w*"
            r"|SqlQuery\w*|FromSql|ExecuteSql|ExecuteSqlAsync)\s*(?:<[^()]*>)?\s*\($"
        ),
    )
    sinks = (
        Sink(
            SQL_RULE,
            re.compile(
                r"\bnew\s+(?:SqlCommand|NpgsqlCommand|MySqlCommand|SqliteCommand|OracleCommand)"
                r"\s*\(|\.\s*(?:FromSqlRaw|ExecuteSqlRaw|ExecuteSqlRawAsync)\s*\("
                r"|\bCommandText\s*=\s*"
            ),
        ),
        Sink(
            XSS_RULE,
            re.compile(r"\bnew\s+(?:HtmlString|MarkupString)\s*\(|\bHtml\s*\.\s*Raw\s*\("),
        ),
        Sink(
            XSS_RULE,
            re.compile(r"(?<![\w.])Content\s*\("),
            None,
            only_if=re.compile(r'"text/html'),
        ),
        Sink(
            COMMAND_RULE,
            re.compile(r"\bProcess\s*\.\s*Start\s*\("),
            1,
            with_text=True,
            only_if=SHELL,
        ),
        # A program chosen by the user.
        Sink(
            COMMAND_RULE,
            re.compile(r"\bProcess\s*\.\s*Start\s*\("),
            unless=SHELL,
            where=AT_START,
        ),
        Sink(COMMAND_RULE, re.compile(r"\bArguments\s*=\s*"), with_text=True),
        Sink(
            PATH_RULE,
            re.compile(
                r"\bFile\s*\.\s*(?:ReadAllText|ReadAllBytes|ReadAllLines|ReadLines|OpenRead|Open"
                r"|OpenText|OpenWrite|WriteAllText|WriteAllBytes|AppendAllText|Delete|Copy|Move"
                r"|Create)\s*\(|\bnew\s+(?:FileStream|StreamReader|StreamWriter|FileInfo)\s*\("
                r"|(?<![\w.])PhysicalFile\s*\("
            ),
            None,
        ),
        Sink(
            SSRF_RULE,
            re.compile(
                # Only on an HTTP client: services of the program have methods called GetAsync too.
                r"\b\w*(?:[Hh]ttp|[Cc]lient)\w*\s*\.\s*(?:GetAsync|GetStringAsync|GetStreamAsync"
                r"|GetByteArrayAsync|PostAsync"
                r"|PutAsync|DeleteAsync|GetFromJsonAsync|PostAsJsonAsync)\s*\("
                r"|\bWebRequest\s*\.\s*Create\s*\("
                r"|\bnew\s+HttpRequestMessage\s*\(\s*HttpMethod\s*\.\s*\w+\s*,"
            ),
            where=AT_START,
        ),
        Sink(
            REDIRECT_RULE,
            re.compile(r"(?<![\w.])Redirect(?:Permanent)?\s*\(|\bResponse\s*\.\s*Redirect\s*\("),
            where=AT_START,
        ),
    )
    settings = (
        Setting(DESERIALIZATION_RULE, FORMATTERS),
        Setting(XXE_RULE, XXE),
    )

    def more(self, code: Code) -> Iterator[tuple[Rule, int]]:
        development = for_development(code.path)
        if not development:
            for match in TRUST_ALL.finditer(code.code):
                yield TLS_RULE, match.start()
        if re.search(r"\b(?:MD5|SHA1|SHA256|SHA512)\b", code.code):
            for match in PASSWORD_HASH.finditer(code.text):
                end = code.text.find(";", match.end())
                value = code.text[match.end() : end if end >= 0 else match.end() + 200]
                names = re.findall(r"[A-Za-z_]\w*", value)
                if any(is_password_name(found) for found in names[-3:]):
                    yield PASSWORD_RULE, match.start()
        if not development:
            for match in WEAK_RANDOM.finditer(code.code):
                start = code.code.rfind("\n", 0, match.start()) + 1
                end = code.code.find(";", match.end())
                line = code.code[start : end if end >= 0 else match.end()]
                name = re.search(r"(\w+)\s*=(?!=)", line)
                function = FUNCTION.findall(code.code[max(0, match.start() - 3000) : match.start()])
                names = ([name.group(1)] if name else []) + [f for f in function[-1:] if f]
                if any(is_unguessable_name(found) for found in names):
                    yield TOKEN_RULE, match.start()
