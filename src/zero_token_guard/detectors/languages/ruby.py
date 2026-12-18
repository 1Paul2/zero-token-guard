"""Rules for Ruby (#166), with Rails, Sinatra and the standard library.

- ZTG-RB-001 SQL built with a value of the request: `where("name = '#{params[:name]}'")`,
  `order(params[:sort])`, and whole queries in `find_by_sql` or `execute`. The forms with
  places (`where("name = ?", name)`) and with a hash (`where(name: name)`) are not reported.
- ZTG-RB-002 Input marked as safe HTML: `raw`, `.html_safe` and `render html:`.
- ZTG-RB-003 A command built with a value: `system`, `exec`, `` `...` ``, `IO.popen`, Open3,
  and `open` of a name that can start with `|`.
- ZTG-RB-004 Text of the request run as code: `eval`, `instance_eval`, `render inline:`.
- ZTG-RB-005 A method or a class chosen by the request: `send(params[:m])`,
  `params[:type].constantize`.
- ZTG-RB-006 Input read with `Marshal.load` or `YAML.load`, which create any object.
- ZTG-RB-007 A file opened at a path with input.
- ZTG-RB-008 An address of the input opened by the server.
- ZTG-RB-009 A redirect to an address of the input.
- ZTG-RB-010 (medium) `params.permit!`, which lets the request set every field of a model.
- ZTG-RB-011 (medium) CSRF protection turned off for every action of a controller of pages.
- ZTG-RB-012 TLS certificates not checked: `OpenSSL::SSL::VERIFY_NONE`, `verify: false`.
- ZTG-RB-013 A password stored with MD5 or SHA (`Digest::SHA256.hexdigest(password)`).
- ZTG-RB-014 A token made with `rand`.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from zero_token_guard.detectors.common.files import for_development
from zero_token_guard.detectors.common.names import is_password_name, is_unguessable_name
from zero_token_guard.detectors.languages.flow import MARK, Language, value_end
from zero_token_guard.detectors.languages.lexer import HASH, Code, Quote, Syntax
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

DETECTOR_NAME = "ruby"
rule = rules_of(DETECTOR_NAME, "RB")

SQL_RULE = rule(
    1, "SQL injection", "CWE-89", "A05",
    "use places or a hash: where(\"name = ?\", name) or where(name: name)",
    "SQL_Injection_Prevention_Cheat_Sheet",
)  # fmt: skip
XSS_RULE = rule(
    2, "Cross-site scripting (input written in the page)", "CWE-79", "A05",
    "let Rails escape the value: remove raw and html_safe, or use sanitize(value)",
    "Cross_Site_Scripting_Prevention_Cheat_Sheet",
)  # fmt: skip
COMMAND_RULE = rule(
    3, "OS command injection", "CWE-78", "A05",
    "give the program and each value apart: system(\"ls\", \"--\", name), never one string",
    "OS_Command_Injection_Defense_Cheat_Sheet",
)  # fmt: skip
CODE_RULE = rule(
    4, "Code injection", "CWE-95", "A05",
    "never run text of the user; look the action up in a list of allowed names",
    "Injection_Prevention_Cheat_Sheet",
)  # fmt: skip
REFLECTION_RULE = rule(
    5, "Method or class chosen by the user", "CWE-470", "A05",
    "map the value to the allowed methods or classes: {\"a\" => A}.fetch(params[:type])",
    "Ruby_on_Rails_Cheat_Sheet",
)  # fmt: skip
DESERIALIZATION_RULE = rule(
    6, "Unsafe deserialization", "CWE-502", "A08",
    "read data of the user with JSON.parse or YAML.safe_load",
    "Deserialization_Cheat_Sheet",
)  # fmt: skip
PATH_RULE = rule(
    7, "Path traversal", "CWE-22", "A01",
    "keep only File.basename(name), and check that the full path stays inside of the folder",
    "Input_Validation_Cheat_Sheet",
)  # fmt: skip
SSRF_RULE = rule(
    8, "Server-side request forgery", "CWE-918", "A01",
    "never open an address taken from the request; check its host against a list of allowed hosts",
    "Server_Side_Request_Forgery_Prevention_Cheat_Sheet",
)  # fmt: skip
REDIRECT_RULE = rule(
    9, "Redirect to an address chosen by the user", "CWE-601", "A01",
    "redirect to a path of the application, or check the host against a list first",
    "Unvalidated_Redirects_and_Forwards_Cheat_Sheet",
)  # fmt: skip
PERMIT_RULE = rule(
    10, "Every field of the request accepted", "CWE-915", "A08",
    "list the fields that users may change: params.require(:user).permit(:name, :email)",
    "Mass_Assignment_Cheat_Sheet",
    Severity.MEDIUM,
)  # fmt: skip
CSRF_RULE = rule(
    11, "CSRF protection turned off", "CWE-352", "A01",
    "keep verify_authenticity_token; turn it off only for an API that does not use cookies",
    "Cross-Site_Request_Forgery_Prevention_Cheat_Sheet",
    Severity.MEDIUM,
)  # fmt: skip
TLS_RULE = rule(
    12, "TLS certificate verification disabled", "CWE-295", "A07",
    "keep VERIFY_PEER; for a private CA, give its file with ca_file",
    "Transport_Layer_Security_Cheat_Sheet",
)  # fmt: skip
PASSWORD_RULE = rule(
    13, "Password stored with a fast hash", "CWE-916", "A04",
    "use has_secure_password, or BCrypt::Password.create(password)",
    "Password_Storage_Cheat_Sheet",
)  # fmt: skip
TOKEN_RULE = rule(
    14, "Token made with a predictable generator", "CWE-338", "A04",
    "use SecureRandom.hex(32) or SecureRandom.urlsafe_base64",
    "Cryptographic_Storage_Cheat_Sheet",
)  # fmt: skip


def _percent(kind: str, holes: str = "") -> tuple[Quote, ...]:
    """`%q(...)`, `%Q[...]`, `%x{...}`: with any of the four pairs of brackets."""
    return tuple(Quote(f"%{kind}{a}", b, holes) for a, b in ("()", "[]", "{}", "<>"))


SYNTAX = Syntax(
    quotes=(
        Quote('"', '"', HASH),
        Quote("'", "'"),
        Quote("`", "`", HASH),
        *_percent("Q", HASH),
        *_percent("", HASH),
        *_percent("q"),
        *_percent("w"),
        *_percent("i"),
        *_percent("x", HASH),
    ),
    line_comments=("#",),
    block_comments=(("\n=begin", "\n=end"),),
    heredoc=r"<<[~-]?(?:(?P<raw>')|[\"`])?(?P<name>[A-Z_][A-Z0-9_]*)['\"`]?",
    heredoc_holes=HASH,
    heredoc_below=True,
    regex_after="(,=~!&|?:;[{",
)
KEYS = r"(?:\s*\[[^\]\n]*\])"
#: The page that sent the browser: going back to it is not a place that an attacker chooses.
NOT_REFERER = r"(?:\s*\[\s*[\"'](?![Rr]eferr?er)[^\]\n]*\])"
#: Rails and Sinatra: `params[:id]`, `params.require(:user)`, `cookies[:a]`, `request.body`.
INPUT = re.compile(
    rf"(?<![\w.:@])params(?:{KEYS}+|\s*\.\s*(?:fetch|dig|require|permit|values_at|to_unsafe_h)\b"
    rf"(?:\s*\([^()\n]*\))?{KEYS}*)"
    rf"|(?<![\w.:@])(?:cookies(?:\s*\.\s*(?:signed|encrypted|permanent))?|session){KEYS}"
    rf"|(?<![\w.:@])request\s*\.\s*(?:query_string|raw_post|body|headers{NOT_REFERER}|env{KEYS}"
    rf"|params{KEYS})"
)
#: `Rails.root.join(...)`, `URI(...)`, `Base64.decode64(...)`: the text goes through.
SAME_TEXT = re.compile(
    r"\b(?:File\s*\.\s*join|Rails\s*\.\s*root\s*\.\s*join|Pathname\s*\.\s*new|URI\s*\.\s*parse"
    r"|URI|Base64\s*\.\s*(?:url|strict_)?decode64|CGI\s*\.\s*unescape|URI\s*\.\s*decode_www_form_component"
    r"|String|ERB::Util\s*\.\s*url_encode)\s*(?=\()"
)
#: The result is not the text: `params[:id].to_i`, `name.size`, `name.present?`.
OTHER_VALUE = re.compile(
    rf"(?:{MARK}+|@{{0,2}}[A-Za-z_]\w*)(?:\s*\[[^\]\n]*\])*"
    r"\s*\.\s*(?:to_i|to_f|to_r|to_sym|size|length|count|present\?|blank\?|nil\?|empty\?|any\?"
    r"|include\?|start_with\?|end_with\?|match\?|in\?|zero\?|positive\?|to_d|tempfile|path)\b"
)
#: A hash or a block: `{ id: params[:id] }` is not the text of a query, nor the value that
#: `case params[:sort]` compares.
HASH_OR_BLOCK = re.compile(r"(?<!#)\{[^{}\n]*\}|\bcase\b[^\n]*")
CHECK = re.compile(
    r"allow|valid|safe|trust|permit|authoriz|same|whitelist|check|verif|block|deny|inside"
    r"|within|include\?|in\?|match\?|=~|start_with\?|\bcase\b|\bwhen\b",
    re.IGNORECASE,
)


def parameter(text: str, _before: str) -> tuple[str, str] | None:
    """`name`, `name = nil`, `name:`, `*args`. Ruby says nothing of the type of a parameter, and
    most of them get ids and records of the program: only `params` counts as input."""
    match = re.match(r"[*&]*(?P<name>[a-z_]\w*)", text)
    return (match["name"], "") if match else None


RUBY = Language(
    syntax=SYNTAX,
    input=INPUT,
    assign=re.compile(
        r"(?<![\w.:@])(?P<names>@{0,2}[a-z_]\w*(?:\s*,\s*@{0,2}[a-z_]\w*)*)\s*"
        r"(?P<op>\+=|<<(?![~-]?[A-Z'\"`])|\|\|=|=(?![=~>]))\s*"
    ),
    function=re.compile(r"(?m)^[ \t]*def\s+(?:self\s*\.\s*)?(?P<name>[A-Za-z_]\w*[?!=]?)\s*\(?"),
    parameter=parameter,
    word=re.compile(r"(?<![\w.:])@{0,2}[A-Za-z_]\w*"),
    same_text=SAME_TEXT,
    other_value=OTHER_VALUE,
    cast=HASH_OR_BLOCK,
    condition=re.compile(r"\b(?:if|unless|elsif|while|until|case)\b"),
    check=CHECK,
    line_ends=True,
    end_word="end",
)

#: A hash as the first argument: `where(name: name)`, `where("name" => name)`.
HASH_FIRST = re.compile(r"""^\s*(?:(?:\w+|"[^"]*"|'[^']*'):(?!:)|(?:"[^"]*"|'[^']*'|:?\w+)\s*=>)""")
SHELL = re.compile(r"""^\s*\(?\s*["'](?:/bin/)?(?:ba)?sh["']\s*,\s*["']-c["']""")
#: The `(` of a call, or the space before its first argument (`system "ls"`, not `raw if a`).
CALL = (
    r"(?:\s*\(|[ \t]+(?!(?:if|unless|and|or|then|do|rescue|while|until|end)\b)"
    r"(?=[\w@:\"'`(\[]))"
)
BARE = r"(?<![\w.:@$])"
PASSWORD_HASH = re.compile(
    r"\bDigest\s*::\s*(?:MD5|SHA1|SHA256|SHA384|SHA512|SHA2)\s*\.\s*(?:hex|base64)?digest\s*"
    r"\(?\s*(?P<value>[@\w.]+)"
)
WEAK_RANDOM = re.compile(rf"{BARE}(?:Kernel\s*\.\s*)?rand\b|\bRandom\s*\.\s*(?:rand|new)\b")
TLS_OFF = re.compile(
    r"\bOpenSSL\s*::\s*SSL\s*::\s*VERIFY_NONE\b|\bssl_verify_mode\s*:\s*:none\b"
    r"|\bverify(?:_ssl)?\s*(?::|=>)\s*false\b|\bverify_ssl\s*(?::|=>)\s*false\b"
)
CSRF_OFF = re.compile(
    r"\bskip_before_action\s+:verify_authenticity_token\b|\bskip_forgery_protection\b"
    r"|\ballow_forgery_protection\s*=\s*false\b"
)
#: Controllers that the browser does not call with the cookies of a session.
NOT_PAGES = re.compile(
    r"api|webhook|hook|callback|oauth|omniauth|saml|graphql|ActionController::API|token"
    r"|inbox|incoming|federation|activitypub|well_known",
    re.IGNORECASE,
)


def _decided(code: str, match: re.Match[str]) -> bool:
    """`mode == VERIFY_NONE`, `verify ? VERIFY_PEER : VERIFY_NONE`, `... if Rails.env.development?`
    or a line under `if options[:no_check_certificate]`: the line compares the option, or a
    setting of the user turns it on."""
    start = code.rfind("\n", 0, match.start()) + 1
    end = code.find("\n", match.end())
    line = code[start : len(code) if end < 0 else end]
    before = code[start : match.start()]
    above = "\n".join(code[:start].splitlines()[-4:])
    return bool(
        re.search(r"\b(?:if|unless|elsif)\b[^\n]*(?:verify|ssl|tls|secure|cert)", above, re.I)
        or re.search(r"[=!]=\s*$|\?\s*[\w:]*\s*:?\s*$|\?\s*\S+\s*:\s*$", before)
        or re.search(r"\s(?:if|unless)\s", line[match.end() - start :])
    )


class RubyRulesDetector(LanguageDetector):
    name = DETECTOR_NAME
    extensions = frozenset({".rb", ".rake"})
    language = RUBY
    queries = Queries(
        SQL_RULE,
        formats=re.compile(r"\b(?:format|sprintf)\s*\($"),
        message=re.compile(
            r"(?:raise\s+\w*(?:Error|Exception)\w*\s*,?|logger\s*\.\s*\w+|puts|print|warn"
            r"|Rails\s*\.\s*logger\s*\.\s*\w+)\s*\(?$"
        ),
    )
    sinks = (
        Sink(
            SQL_RULE,
            re.compile(
                r"\.\s*(?:where|not|or|having|order|reorder|group|joins|select|pluck|from|lock"
                rf"|update_all|delete_all|destroy_all|calculate|count_by_sql|find_by_sql){CALL}"
                r"|\b(?:connection|DB|db|conn)\s*\.\s*(?:execute|exec_query|exec|select_all"
                rf"|select_value|select_values|select_rows|select_one|query\w*){CALL}"
            ),
            unless=HASH_FIRST,
        ),
        Sink(XSS_RULE, re.compile(rf"{BARE}raw{CALL}")),
        Sink(XSS_RULE, re.compile(r"\brender\s*\(?\s*html:\s*")),
        # `"<p>#{params[:a]}</p>".html_safe`: the value before `.html_safe`.
        Sink(
            XSS_RULE,
            re.compile(
                r"(?<=[\s(=,])(?=(?:\"[^\"\n]*\"|params(?:\[[^\]\n]*\])+|@?[a-z_]\w*)"
                r"\s*\.\s*html_safe\b)"
            ),
        ),
        Sink(
            COMMAND_RULE,
            re.compile(
                rf"{BARE}(?:Kernel\s*\.\s*)?(?:system|exec|spawn){CALL}"
                rf"|\b(?:IO\s*\.\s*popen|Open3\s*\.\s*(?:capture2e?|capture3|popen2e?|popen3"
                rf"|pipeline\w*)|PTY\s*\.\s*spawn){CALL}|`"
            ),
            with_text=True,
            unless=SHELL,
        ),
        Sink(
            COMMAND_RULE,
            re.compile(rf"{BARE}(?:Kernel\s*\.\s*)?(?:system|exec|spawn){CALL}"),
            None,
            with_text=True,
            only_if=SHELL,
        ),
        # `open("|ls")` runs a command.
        Sink(COMMAND_RULE, re.compile(rf"{BARE}(?:Kernel\s*\.\s*)?open{CALL}"), where=AT_START),
        Sink(
            CODE_RULE,
            re.compile(
                rf"{BARE}(?:eval|instance_eval|class_eval|module_eval|instance_exec){CALL}"
                r"|\brender\s*\(?\s*inline:\s*"
            ),
        ),
        Sink(
            REFLECTION_RULE,
            re.compile(
                rf"\.\s*(?:send|public_send|__send__|try|method){CALL}"
                rf"|\bObject\s*\.\s*const_get{CALL}"
            ),
            where=AT_START,
        ),
        Sink(
            REFLECTION_RULE,
            re.compile(
                r"(?<=[\s(=,])(?=(?:params(?:\[[^\]\n]*\])+|@?[a-z_]\w*)\s*\.\s*(?:safe_)?"
                r"constantize\b)"
            ),
            where=AT_START,
        ),
        Sink(
            DESERIALIZATION_RULE,
            re.compile(
                rf"\b(?:Marshal\s*\.\s*(?:load|restore)|(?:YAML|Psych)\s*\.\s*(?:unsafe_)?load"
                rf"|Oj\s*\.\s*object_load){CALL}"
            ),
        ),
        Sink(
            PATH_RULE,
            re.compile(
                r"(?:\b(?:File|IO)\s*\.\s*(?:read|binread|readlines|open|new|write|binwrite|delete"
                r"|unlink|foreach)|\bFileUtils\s*\.\s*(?:rm|rm_r|rm_rf|rm_f|cp|cp_r|mv|copy"
                rf"|move|remove)|{BARE}send_file){CALL}|\brender\s*\(?\s*file:\s*"
            ),
        ),
        Sink(
            SSRF_RULE,
            re.compile(
                r"(?:\bNet\s*::\s*HTTP\s*\.\s*(?:get|get_response|post|post_form|start)"
                r"|\bURI\s*\.\s*open|\b(?:HTTParty|Faraday|RestClient|Excon|HTTP|Typhoeus)\s*\.\s*"
                rf"(?:get|post|put|patch|delete|head|new)){CALL}"
            ),
            where=AT_START,
        ),
        Sink(REDIRECT_RULE, re.compile(rf"{BARE}redirect_to{CALL}"), where=AT_START),
    )
    settings = (
        Setting(
            PERMIT_RULE, re.compile(r"\bparams\s*(?:\.\s*\w+\s*(?:\([^()\n]*\))?\s*)*\.\s*permit!")
        ),
    )

    def more(self, code: Code) -> Iterator[tuple[Rule, int]]:
        development = for_development(code.path)
        if not development:
            for match in TLS_OFF.finditer(code.code):
                if not _decided(code.code, match):
                    yield TLS_RULE, match.start()
            if not NOT_PAGES.search(str(code.path)):
                for match in CSRF_OFF.finditer(code.code):
                    statement = code.code[match.end() : value_end(code, match.end(), True)]
                    if re.search(r"\b(?:only|except|if|unless):", statement):
                        continue  # some actions, or some requests: the program decided
                    head = code.code[: match.start()]
                    names = re.findall(r"\b(?:class|module)\s+[\w:]+(?:\s*<\s*[\w:]+)?", head)
                    if not NOT_PAGES.search(" ".join(names)):
                        yield CSRF_RULE, match.start()
        for match in PASSWORD_HASH.finditer(code.text):
            if is_password_name(match.group("value").rsplit(".", 1)[-1].lstrip("@")):
                yield PASSWORD_RULE, match.start()
        if not development:
            for match in WEAK_RANDOM.finditer(code.code):
                line = code.code[code.code.rfind("\n", 0, match.start()) + 1 : match.start()]
                name = re.search(r"(@?\w+)\s*(?:\|\|)?=(?!=)[^=]*$", line)
                if name and is_unguessable_name(name.group(1).lstrip("@")):
                    yield TOKEN_RULE, match.start()
