"""Rules for PHP (#163), with Laravel, Symfony and WordPress.

- ZTG-PHP-001 SQL built with a value (`"... WHERE id = " . $_GET['id']`, `"... name = '$name'"`,
  `sprintf`), also in `whereRaw`, `DB::raw` and `$wpdb->query`. A parameter of a function counts
  when it is written where a value goes, and not the name of a table.
- ZTG-PHP-002 Input written in the page with `echo`, `print` or `<?=`. Any function around it
  (`htmlspecialchars`, `esc_html`) counts as a check.
- ZTG-PHP-003 A command built with a value (`exec("convert " . $file)`), without `escapeshellarg`.
- ZTG-PHP-004 `unserialize` of input, without `allowed_classes`.
- ZTG-PHP-005 `include` or `require` of a file that the input chooses.
- ZTG-PHP-006 A file read, written or deleted at a path with input.
- ZTG-PHP-007 An address of the input opened by the server (`curl`, Guzzle, `Http::get`).
- ZTG-PHP-008 `eval` of input, or a function that the input chooses.
- ZTG-PHP-009 A connection that does not check the certificate.
- ZTG-PHP-010 A password stored with `md5`, `sha1` or a fast `hash`.
- ZTG-PHP-011 A redirect to an address of the input.
- ZTG-PHP-012 (medium) A Laravel model that accepts every field: `$guarded = []`.
- ZTG-PHP-013 An upload saved with the name that the client chose, without a check of its type.
- ZTG-PHP-014 XML read with `LIBXML_NOENT`, which opens the files that the XML names.
- ZTG-PHP-015 A token made with `rand`, `mt_rand` or `uniqid`.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from zero_token_guard.detectors.common.files import for_development
from zero_token_guard.detectors.common.names import is_password_name, is_unguessable_name
from zero_token_guard.detectors.languages.flow import MARK, TEXT, Language, matching, value_end
from zero_token_guard.detectors.languages.lexer import PHP, Code, Quote, Syntax
from zero_token_guard.detectors.languages.rule import (
    AFTER_TEXT,
    AT_START,
    LanguageDetector,
    Queries,
    Setting,
    Sink,
    rules_of,
)
from zero_token_guard.findings import Severity
from zero_token_guard.rules import Rule

DETECTOR_NAME = "php"
rule = rules_of(DETECTOR_NAME, "PHP")

SQL_RULE = rule(
    1, "SQL injection", "CWE-89", "A05",
    "use placeholders: $db->prepare('... WHERE id = ?') and execute([$id]), or $wpdb->prepare",
    "SQL_Injection_Prevention_Cheat_Sheet",
)  # fmt: skip
XSS_RULE = rule(
    2, "Cross-site scripting (input written in the page)", "CWE-79", "A05",
    "write htmlspecialchars($value, ENT_QUOTES) instead of the value",
    "Cross_Site_Scripting_Prevention_Cheat_Sheet",
)  # fmt: skip
COMMAND_RULE = rule(
    3, "OS command injection", "CWE-78", "A05",
    "pass each value through escapeshellarg, or give proc_open an array with the arguments",
    "OS_Command_Injection_Defense_Cheat_Sheet",
)  # fmt: skip
UNSERIALIZE_RULE = rule(
    4, "Unsafe deserialization", "CWE-502", "A08",
    "read data of the user with json_decode, or pass ['allowed_classes' => false]",
    "Deserialization_Cheat_Sheet",
)  # fmt: skip
INCLUDE_RULE = rule(
    5, "File of the program chosen by the user", "CWE-98", "A05",
    "look the page up in a list of allowed names: $pages[$name] ?? 'home.php'",
    "Input_Validation_Cheat_Sheet",
)  # fmt: skip
PATH_RULE = rule(
    6, "Path traversal", "CWE-22", "A01",
    "keep only basename($name), and check that realpath() stays inside of the folder",
    "Input_Validation_Cheat_Sheet",
)  # fmt: skip
SSRF_RULE = rule(
    7, "Server-side request forgery", "CWE-918", "A01",
    "never open an address taken from the request; check its host against a list of allowed hosts",
    "Server_Side_Request_Forgery_Prevention_Cheat_Sheet",
)  # fmt: skip
EVAL_RULE = rule(
    8, "Code injection", "CWE-95", "A05",
    "never run text of the user; look the action up in a list of allowed functions",
    "Injection_Prevention_Cheat_Sheet",
)  # fmt: skip
TLS_RULE = rule(
    9, "TLS certificate verification disabled", "CWE-295", "A07",
    "keep the check on; for a private CA, give its file with CURLOPT_CAINFO or 'verify' => $path",
    "Transport_Layer_Security_Cheat_Sheet",
)  # fmt: skip
PASSWORD_RULE = rule(
    10, "Password stored with a fast hash", "CWE-916", "A04",
    "use password_hash($password, PASSWORD_DEFAULT) and password_verify",
    "Password_Storage_Cheat_Sheet",
)  # fmt: skip
REDIRECT_RULE = rule(
    11, "Redirect to an address chosen by the user", "CWE-601", "A01",
    "redirect only to paths of your site, or check the host of the address against a list",
    "Unvalidated_Redirects_and_Forwards_Cheat_Sheet",
)  # fmt: skip
GUARDED_RULE = rule(
    12, "Model that accepts every field", "CWE-915", "A08",
    "list the fields that users may change: protected $fillable = ['name', 'email']",
    "Mass_Assignment_Cheat_Sheet",
    Severity.MEDIUM,
)  # fmt: skip
UPLOAD_RULE = rule(
    13, "Upload saved with the name of the client", "CWE-434", "A06",
    "make a new name, and accept only a list of extensions, such as jpg, png and pdf",
    "File_Upload_Cheat_Sheet",
)  # fmt: skip
XXE_RULE = rule(
    14, "XML parser that reads external entities", "CWE-611", "A02",
    "remove LIBXML_NOENT; the parser does not need it to read normal XML",
    "XML_External_Entity_Prevention_Cheat_Sheet",
)  # fmt: skip
TOKEN_RULE = rule(
    15, "Token made with a predictable generator", "CWE-338", "A04",
    "use bin2hex(random_bytes(32)), or random_int for a number",
    "Cryptographic_Storage_Cheat_Sheet",
)  # fmt: skip

SYNTAX = Syntax(
    quotes=(Quote("'", "'"), Quote('"', '"', PHP), Quote("`", "`", PHP)),
    line_comments=("//", "#"),
    heredoc=r"""<<<[ \t]*(?:(?P<raw>')|")?(?P<name>[A-Za-z_]\w*)['"]?(?=\r?\n)""",
    heredoc_holes=PHP,
    tags=True,
)
KEYS = r"(?:\s*\[[^\]\n]*\])*"
#: Laravel, Symfony and PSR-7, the superglobals and WordPress.
INPUT = re.compile(
    rf"\$_(?:GET|POST|REQUEST|COOKIE)\b{KEYS}"
    r"""|\$_FILES\s*\[[^\]\n]*\]\s*\[\s*['"]?name['"]?\s*\](?:\s*\[[^\]\n]*\])*"""
    r"""|\$_SERVER\s*\[\s*['"]?(?:HTTP_\w+|QUERY_STRING|REQUEST_URI|PHP_SELF|PATH_INFO)['"]?\s*\]"""
    r"|(?:\$(?:this->)?request|\brequest\(\s*\))\s*->\s*(?:(?:query|request|cookies|headers)\s*->"
    r"\s*)?(?:input|query|get|post|cookie|header|string|json|all|only|except|getContent"
    rf"|getQueryParams|getParsedBody|getQueryParam|getParam)\s*\([^()]*\){KEYS}"
    r"""|\brequest\(\s*['"][^()]*\)|\b(?:Request|Input)::(?:input|get|query|all|post)\([^()]*\)"""
    r"|\bfilter_input\s*\((?![^()]*FILTER_)[^()]*\)"
    r"""|\bfile_get_contents\s*\(\s*['"]php://input['"]\s*\)"""
)
PARAMETER = re.compile(
    r"^(?:(?:public|private|protected|readonly)\s+)*(?P<type>\??[\w\\|]+\s+)?(?:&|\.\.\.)?\s*"
    r"(?P<name>\$\w+)\s*(?:=\s*(?P<default>.*))?$",
    re.DOTALL,
)
TEXT_TYPES = frozenset({"", "string", "?string", "mixed", "array", "string|null", "null|string"})


def parameter(text: str, _before: str) -> tuple[str, str] | None:
    match = PARAMETER.match(text)
    if match is None:
        return None
    kind = TEXT if (match["type"] or "").strip().casefold() in TEXT_TYPES else ""
    if re.match(r"-?\d|true\b|false\b", match["default"] or "", re.IGNORECASE):
        kind = ""  # `$page = 1`
    return match["name"], kind


VALUE = rf"(?:{MARK}+|\$\w+{KEYS})"
PHP_LANGUAGE = Language(
    syntax=SYNTAX,
    input=INPUT,
    assign=re.compile(rf"(?P<names>\$\w+){KEYS}\s*(?P<op>\.=|\?\?=|=(?![=>~]))\s*"),
    function=re.compile(r"\bfunction\b\s*&?\s*(?P<name>\w*)\s*\(|\bfn\s*&?\s*\("),
    parameter=parameter,
    word=re.compile(r"\$\w+"),
    same_text=re.compile(
        r"(?<![\w$>:])(?:trim|[lr]trim|strtolower|strtoupper|ucfirst|ucwords|rawurldecode"
        r"|urldecode|stripslashes|wp_unslash|html_entity_decode|strval|implode|join|nl2br"
        r"|base64_decode|substr|mb_substr)\s*(?=\()"
    ),
    other_value=re.compile(r"\$\w+\s*\??(?:->|::)\s*\$?\w+"),
    cast=re.compile(
        rf"\(\s*(?:int|integer|float|double|bool|boolean)\s*\)\s*{VALUE}"
        rf"|{VALUE}\s*[-+*/%](?![=>])|(?<=[-+*/%])\s*{VALUE}"
    ),
    condition=re.compile(r"\b(?:if|elseif|while|switch|match)\s*\("),
    check=re.compile(
        r"allow|valid|safe|trust|permit|authoriz|same|whitelist|check|verif|block|deny|inside|within"
        r"|in_array|array_key_exists|preg_match|ctype_|is_numeric|is_int|filter_var|realpath"
        r"|strpos|str_contains|str_starts_with|\bisset\s*\(\s*\$\w+\s*\[\s*\$|hash_equals",
        re.IGNORECASE,
    ),
    fill=re.compile(
        r"\bforeach\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)\b[^()]*?\bas\s+(?:\$\w+\s*=>\s*)?"
        r"(?P<names>\$\w+)\s*\)"
    ),
)

FUNCTION = r"(?<![\w$>:\\])\\?"
DATABASE = r"\$(?:this->)?(?:pdo|db|dbh|conn|connection|mysqli|database|link|wpdb|sqlite)"
PASSWORD_HASH = re.compile(
    rf"{FUNCTION}(?:md5|sha1|hash\s*\(\s*['\"](?:md5|sha1|sha256|sha512)['\"]\s*,)\s*\(?"
)
WEAK_RANDOM = re.compile(rf"{FUNCTION}(?:mt_rand|rand|uniqid|lcg_value|str_shuffle|microtime)\s*\(")
CLIENT_NAME = re.compile(r"""\$_FILES\s*\[[^\]\n]*\]\s*\[\s*['"]name['"]\s*\]""")
TYPE_CHECK = re.compile(
    r"pathinfo|PATHINFO_EXTENSION|getimagesize|finfo|mime|in_array|preg_match|allowed|exif_imagetype"
    r"|wp_check_filetype|valid",
    re.IGNORECASE,
)


# Correccion - Poll: PHP solo se revisaba por secretos y datos personales (#163)
class PhpRulesDetector(LanguageDetector):
    name = DETECTOR_NAME
    extensions = frozenset({".php", ".phtml", ".php5", ".php7"})
    language = PHP_LANGUAGE
    queries = Queries(
        SQL_RULE,
        formats=re.compile(r"\bv?sprintf\s*\($"),
        pieces=re.compile(
            r"(?:->|::)\s*(?:(?:orW|w)hereRaw|(?:orH|h)avingRaw|orderByRaw|groupByRaw|selectRaw"
            r"|fromRaw|joinRaw)\s*\(|\bDB::raw\s*\("
        ),
        message=re.compile(
            r"(?:Exception|Error|error_log|trigger_error|die|exit|log|info|debug|warning|notice"
            r"|writeln|__|_e)\s*\($|\b(?:echo|print)$"
        ),
    )
    sinks = (
        Sink(
            SQL_RULE,
            re.compile(
                rf"{FUNCTION}mysql_query\s*\(|{DATABASE}\s*->\s*(?:query|exec"
                r"|get_results|get_row|get_var|get_col|multi_query)\s*\("
                r"|\bDB::(?:select|statement|unprepared|insert|update|delete)\s*\("
            ),
        ),
        Sink(SQL_RULE, re.compile(rf"{FUNCTION}mysqli_(?:multi_)?query\s*\("), 1),
        Sink(XSS_RULE, re.compile(r"(?<![\w$>:])(?:echo|print)\b\s*|<\?=\s*")),
        Sink(XSS_RULE, re.compile(rf"{FUNCTION}(?:printf|die|exit)\s*\("), None),
        # `$html .= '<p>Hello ' . $_GET['name'] . '</p>'`
        Sink(
            XSS_RULE,
            re.compile(r"\$\w+\s*\.?=(?![=>])\s*|\breturn\b\s*"),
            where=AFTER_TEXT,
            only_if=re.compile(r"<[a-z][a-z0-9]*(?:\s[^<>]*)?>", re.IGNORECASE),
        ),
        Sink(
            COMMAND_RULE,
            re.compile(rf"{FUNCTION}(?:system|exec|shell_exec|passthru|popen|proc_open)\s*\(|`"),
            with_text=True,
        ),
        Sink(
            UNSERIALIZE_RULE,
            re.compile(rf"{FUNCTION}(?:maybe_)?unserialize\s*\("),
            unless=re.compile(r"allowed_classes"),
        ),
        Sink(INCLUDE_RULE, re.compile(r"(?<![\w$>:])(?:include|require)(?:_once)?\b\s*")),
        Sink(
            PATH_RULE,
            re.compile(
                rf"{FUNCTION}(?:file_get_contents|readfile|fopen|file|unlink|file_put_contents"
                r"|rmdir|scandir|copy|rename|highlight_file|show_source)\s*\("
                r"|\bnew\s+SplFileObject\s*\(|\bresponse\(\)\s*->\s*(?:download|file)\s*\("
            ),
            unless=re.compile(r"""^\s*['"]https?://[^/'"]+/"""),
        ),
        Sink(SSRF_RULE, re.compile(rf"{FUNCTION}(?:curl_init|wp_remote_\w+)\s*\("), where=AT_START),
        Sink(
            SSRF_RULE,
            re.compile(
                r"\bCURLOPT_URL\s*(?:,|=>)\s*"
                r"|\bHttp::(?:\w+\([^()]*\)\s*->\s*)*(?:get|post|put|patch|delete|head)\s*\("
                r"|\$(?:this->)?(?:http|httpClient|client|guzzle)\s*->\s*(?:get|post|put|head)\s*\("
            ),
            where=AT_START,
        ),
        Sink(
            SSRF_RULE,
            re.compile(r"\$(?:this->)?(?:http|httpClient|client|guzzle)\s*->\s*request\s*\("),
            1,
            AT_START,
        ),
        Sink(
            EVAL_RULE,
            re.compile(
                rf"{FUNCTION}(?:eval|assert|create_function|call_user_func(?:_array)?)\s*\("
            ),
        ),
        Sink(
            REDIRECT_RULE,
            re.compile(rf"{FUNCTION}header\s*\("),
            where=AT_START,
            only_if=re.compile(r"""^\s*['"]\s*location\s*:""", re.IGNORECASE),
        ),
        Sink(
            REDIRECT_RULE,
            re.compile(
                r"(?<![\w$>:])(?:wp_)?redirect\s*\(|\bredirect\(\)\s*->\s*(?:to|away)\s*\("
                r"|\bRedirect::(?:to|away)\s*\(|\bnew\s+RedirectResponse\s*\("
                r"|\$this->redirect\s*\("
            ),
            where=AT_START,
        ),
    )
    settings = (
        Setting(
            EVAL_RULE, re.compile(r"\$_(?:GET|POST|REQUEST|COOKIE)\s*\[[^\]\n]*\]\s*\((?!\s*int)")
        ),
        Setting(XXE_RULE, re.compile(r"\bLIBXML_NOENT\b")),
        Setting(GUARDED_RULE, re.compile(r"\bprotected\s+(?:static\s+)?\$guarded\s*=\s*\[\s*\]")),
    )

    def more(self, code: Code) -> Iterator[tuple[Rule, int]]:
        if not for_development(code.path):
            for match in TLS_OFF.finditer(code.text):
                yield TLS_RULE, match.start()
        for match in PASSWORD_HASH.finditer(code.text):
            end = value_end(code, match.end(), False, commas=True)
            value = re.search(
                r"(?:\$|->|\[['\"])(\w+)(?:['\"]\])?\s*$", code.text[match.end() : end]
            )
            if value and is_password_name(value.group(1)) and "pwned" not in code.text.casefold():
                yield PASSWORD_RULE, match.start()
        for match in WEAK_RANDOM.finditer("" if for_development(code.path) else code.code):
            line = code.code[code.code.rfind("\n", 0, match.start()) + 1 : match.start()]
            name = re.search(r"\$(?:this->)?(\w+)\s*=(?!=)[^;]*$", line)
            if name and is_unguessable_name(name.group(1)):
                yield TOKEN_RULE, match.start()
        if "move_uploaded_file" in code.code and not TYPE_CHECK.search(code.code):
            names = [
                m.group(1)
                for m in re.finditer(r"(\$\w+)\s*\.?=\s*([^;]+);", code.text)
                if CLIENT_NAME.search(m.group(2))
            ]
            for match in re.finditer(r"\bmove_uploaded_file\s*\(", code.code):
                close = matching(code.code, match.end()) or match.end()
                arguments = code.text[match.end() : close]
                if CLIENT_NAME.search(arguments) or any(
                    re.search(rf"{re.escape(name)}\b", arguments) for name in names
                ):
                    yield UPLOAD_RULE, match.start()


TLS_OFF = re.compile(
    r"""\bCURLOPT_SSL_VERIFY(?:PEER|HOST)\s*(?:,|=>)\s*(?:false|0)\b|\bwithoutVerifying\s*\("""
    r"""|['"](?:verify|verify_peer|verify_peer_name|sslverify|verify_host)['"]\s*=>\s*false\b""",
    re.IGNORECASE,
)
