"""Personal data detector (issue #16).

Catches personal information written into code, config or docs before it gets published:
a personal email address in a config file, a real card number or national ID in test data.

Every rule is built to stay quiet on normal code:
- Emails: addresses meant to be public or obviously fake are allowed: `noreply` addresses
  (including GitHub's `@users.noreply.github.com`), reserved example domains (`example.com`,
  `.test`, `.invalid`...), role addresses (`support@`, `security@`), placeholder names
  (`john.doe@`, `user@`), author/copyright lines and files such as AUTHORS or LICENSE. The
  config file (#22) adds the user's own list of public addresses.
- Card numbers must pass the Luhn check and start like a real card; documented test cards
  (`4242 4242 4242 4242`) are allowed.
- National IDs are only matched in formats with a checksum (Spanish DNI/NIE, Brazilian CPF)
  or a very specific shape (US SSN with dashes; Costa Rican cedula, only on a line that
  says "cedula").
- Phone numbers need an international prefix (`+<country code> <number>`) and are medium severity,
  so they are hidden by default; fictional numbers (`555-01xx`) are allowed.

Values are always masked in findings (#14).
"""

from __future__ import annotations

import bisect
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path

from zero_token_guard.detectors.base import Detector, SourceFile
from zero_token_guard.findings import Finding, Severity
from zero_token_guard.privacy import mask
from zero_token_guard.rules import Rule, register

DETECTOR_NAME = "personal-data"
CWE_PERSONAL_INFORMATION = "CWE-359"
CHEAT_SHEET = "User_Privacy_Protection_Cheat_Sheet"


def _register(rule_id: str, title: str, severity: Severity, fix_hint: str) -> Rule:
    return register(
        Rule(
            rule_id=rule_id,
            title=title,
            severity=severity,
            cwe=CWE_PERSONAL_INFORMATION,
            owasp="A01",
            fix_hint=fix_hint,
            cheat_sheet=CHEAT_SHEET,
            detector=DETECTOR_NAME,
        )
    )


HINT_FAKE_DATA = "use obviously fake data in code and tests, and keep real records out of the repo"

EMAIL_RULE = _register(
    "ZTG-PII-001",
    "Personal email address",
    Severity.HIGH,
    "use a placeholder such as user@example.com, or read the address from configuration",
)
CARD_RULE = _register(
    "ZTG-PII-002",
    "Credit card number",
    Severity.HIGH,
    "use a documented test card such as 4242 4242 4242 4242; never store real card numbers",
)
SSN_RULE = _register("ZTG-PII-003", "US Social Security number", Severity.HIGH, HINT_FAKE_DATA)
DNI_RULE = _register("ZTG-PII-004", "Spanish DNI/NIE number", Severity.HIGH, HINT_FAKE_DATA)
CPF_RULE = _register("ZTG-PII-005", "Brazilian CPF number", Severity.HIGH, HINT_FAKE_DATA)
CEDULA_RULE = _register("ZTG-PII-006", "Costa Rican cedula number", Severity.HIGH, HINT_FAKE_DATA)
PHONE_RULE = _register(
    "ZTG-PII-007",
    "Phone number",
    Severity.MEDIUM,
    "use a fictional number (for example +1 202 555 0123) in code and tests",
)

# --- emails -----------------------------------------------------------------------------------

# Correccion - Poll: la n de un salto de linea ya no se toma como parte de un correo
EMAIL = re.compile(
    # It starts after another kind of character, or after the escape of a line break or tab.
    r"(?:(?<![\w.%+\-/:@])(?!(?<=\\)[nrt])|(?<=\\[nrt]))"
    r"([A-Za-z0-9][A-Za-z0-9._%+\-]{0,63})@"
    r"((?:[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?\.)+([A-Za-z]{2,24}))(?![\w\-@])"
)

#: Domains reserved for documentation and testing (RFC 2606, RFC 6761) and common
#: placeholder domains. Subdomains are allowed too.
ALLOWED_DOMAINS = frozenset(
    {
        "example.com", "example.org", "example.net", "example.edu",
        "users.noreply.github.com", "noreply.github.com", "localhost",
        "domain.com", "yourdomain.com", "mydomain.com", "yourcompany.com", "company.com",
        "email.com", "acme.com", "test.com",
    }
)  # fmt: skip
ALLOWED_TLDS = frozenset({"test", "example", "invalid", "localhost", "local", "internal"})

#: Extensions that look like a top-level domain in `logo@2x.png` or `pkg@1.0.js`.
FILE_EXTENSION_TLDS = frozenset(
    {
        "png", "jpg", "jpeg", "gif", "svg", "webp", "ico", "bmp", "js", "mjs", "cjs", "ts",
        "tsx", "jsx", "css", "scss", "html", "htm", "json", "py", "md", "txt", "xml", "yml",
        "yaml", "toml", "map", "vue", "rb", "go", "rs", "java", "kt", "swift", "php", "lock",
        "zip", "gz", "tar", "pdf", "csv", "sh", "exe", "dll",
    }
)  # fmt: skip

#: Shared mailboxes, meant to be public.
ROLE_LOCAL_PARTS = frozenset(
    {
        "info", "support", "help", "contact", "hello", "hi", "sales", "security", "admin",
        "administrator", "webmaster", "postmaster", "hostmaster", "abuse", "privacy", "legal",
        "press", "team", "dev", "devs", "developers", "git", "root", "office", "billing",
        "feedback", "jobs", "careers", "marketing", "notifications", "mailer-daemon",
        "bounce", "bounces", "service", "accounts", "noc", "ops", "it", "hr", "news",
        "newsletter", "community", "opensource", "oss", "bugs", "sig", "list", "lists",
        "announce", "users", "discuss", "maintainers", "committers",
    }
)  # fmt: skip

#: Local parts that are obviously placeholders.
PLACEHOLDER_LOCAL_PARTS = frozenset(
    {
        "test", "tests", "testing", "user", "username", "user1", "user2", "foo", "bar", "baz",
        "someone", "somebody", "name", "me", "you", "your", "yourname", "your.name",
        "your_email", "your-email", "youremail", "john.doe", "jane.doe", "johndoe", "janedoe",
        "john", "jane", "alice", "bob", "carol", "firstname.lastname", "first.last", "dummy",
        "fake", "sample", "example", "email", "mail", "nobody", "anonymous", "demo",
    }
)  # fmt: skip

#: Lines that credit someone on purpose: authors, maintainers, copyright notices,
#: "Written by Jane Smith (...)", "Contact: ...". They are meant to be public.
ATTRIBUTION = re.compile(
    r"__author__|__maintainer__|__email__|\bauthors?\b|\bmaintainers?\b|copyright|"
    r"\bcontributors?\b|signed-off-by|co-authored-by|@author|\bcontact\s*:|thanks\s+to\b|"
    r"\bcredits?\b|\b(?:written|contributed|ported|created|maintained|modified|cloned|"
    r"patch(?:ed)?|tweaks?|reported|suggested|fixed)\s+by\b|\bby\s+[A-Z][\w\-]+\s+[A-Z]",
    re.IGNORECASE,
)

#: Comment markers of common languages. An email in a comment is almost always a credit
#: ("# Jane Smith <jane@...> added this"); personal data that leaks lives in strings and
#: config values, which are still checked.
COMMENT = re.compile(r"^\s*(?:#|//|/\*|\*|--|;|<!--|%|rem\s)|\s(?:#|//)\s", re.IGNORECASE)

#: Files where `#` starts a heading, not a comment.
PROSE_EXTENSIONS = frozenset({".md", ".markdown", ".rst", ".txt", ".adoc"})


def _email_is_allowed(local: str, domain: str, tld: str, allowlist: frozenset[str]) -> bool:
    local, domain, tld = local.casefold(), domain.casefold(), tld.casefold()
    if f"{local}@{domain}" in allowlist or domain in allowlist:
        return True
    if tld in ALLOWED_TLDS or tld in FILE_EXTENSION_TLDS:
        return True
    if any(domain == d or domain.endswith("." + d) for d in ALLOWED_DOMAINS):
        return True
    base = local.split("+", 1)[0]
    if base in ROLE_LOCAL_PARTS or base in PLACEHOLDER_LOCAL_PARTS:
        return True
    # Mailing lists and team mailboxes: `python-dev@`, `email-sig@`, `sendmail-bugs@`.
    if any(part in ROLE_LOCAL_PARTS for part in re.split(r"[-_.]", base)[1:]):
        return True
    squashed = base.replace("-", "").replace("_", "").replace(".", "")
    return "noreply" in squashed or "donotreply" in squashed


# --- numbers ----------------------------------------------------------------------------------

#: 13 to 19 digits, optionally in groups separated by single spaces or dashes.
CARD = re.compile(r"(?<![\w.\-])(\d{4}(?:[ \-]?\d{2,4}){2,4}\d?)(?![\w.]|-\d)")

#: Card numbers published by payment providers for testing.
TEST_CARDS = frozenset(
    {
        "4242424242424242", "4000056655665556", "4111111111111111", "4012888888881881",
        "4222222222222", "5555555555554444", "5200828282828210", "5105105105105100",
        "2223003122003222", "378282246310005", "371449635398431", "378734493671000",
        "6011111111111117", "6011000990139424", "3056930009020004", "36227206271667",
        "3566002020360505", "6200000000000005", "4000000000000002", "4000000000009995",
    }
)  # fmt: skip

CARD_PREFIX = re.compile(r"^(?:4|5[1-5]|2[2-7]|3[47]|3[0689]|6011|65|64[4-9]|35|62)")


def luhn_valid(digits: str) -> bool:
    total = 0
    for index, char in enumerate(reversed(digits)):
        value = int(char)
        if index % 2 == 1:
            value *= 2
            if value > 9:
                value -= 9
        total += value
    return total % 10 == 0


def _is_card(value: str) -> bool:
    digits = re.sub(r"[ \-]", "", value)
    if not 13 <= len(digits) <= 19 or not CARD_PREFIX.match(digits):
        return False
    if digits in TEST_CARDS or len(set(digits)) <= 2:
        return False
    separators = set(re.findall(r"[ \-]", value))
    return len(separators) <= 1 and luhn_valid(digits)


SSN = re.compile(r"(?<![\w.\-])((?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4})(?![\w\-]|\.\d)")
#: Numbers used in documentation and advertising, never issued to a person.
FAKE_SSNS = frozenset({"123-45-6789", "078-05-1120", "219-09-9999"})

DNI = re.compile(r"(?<![\w.\-])(\d{8}-?[A-Z]|[XYZ]-?\d{7}-?[A-Z])(?![\w\-+])")
DNI_LETTERS = "TRWAGMYFPDXBNJZSQVHLCKE"


def dni_valid(value: str) -> bool:
    value = value.replace("-", "")
    number = value[:-1].replace("X", "0").replace("Y", "1").replace("Z", "2")
    if len(set(number)) == 1:
        return False
    return DNI_LETTERS[int(number) % 23] == value[-1]


CPF = re.compile(r"(?<![\w.\-])(\d{3}\.\d{3}\.\d{3}-\d{2})(?![\w.\-])")


def cpf_valid(value: str) -> bool:
    digits = [int(char) for char in value if char.isdigit()]
    if len(set(digits)) == 1:
        return False
    for size in (9, 10):
        total = sum(d * w for d, w in zip(digits[:size], range(size + 1, 1, -1), strict=True))
        check = total * 10 % 11 % 10
        if check != digits[size]:
            return False
    return True


CEDULA = re.compile(r"(?<![\w.\-])([1-9]-\d{4}-\d{4})(?![\w\-]|\.\d)")
CEDULA_CONTEXT = re.compile(r"c[eé]dula", re.IGNORECASE)

PHONE = re.compile(
    r"(?<![\w+])(\+[1-9]\d{0,2}(?:[ .\-]?\(\d{1,4}\))?(?:[ .\-]?\d{2,5}){2,5})(?!\w|\.\d)"
)


def _is_phone(value: str) -> bool:
    digits = re.sub(r"\D", "", value)
    if not 8 <= len(digits) <= 15 or len(set(digits)) <= 2:
        return False
    if digits[1:] in "1234567890123456789" or digits in "1234567890123456789":
        return False
    # Fictional North American numbers: 555-0100 to 555-0199.
    return not (digits.startswith("1") and len(digits) == 11 and digits[4:8] == "5550")


# --- detector ---------------------------------------------------------------------------------

#: Files that list people on purpose, or that tools generate.
SKIPPED_FILES = frozenset(
    {
        "authors", "contributors", "maintainers", "codeowners", ".mailmap", "license",
        "licence", "copying", "notice", "changelog", "changes", "history", "pkg-info",
        "metadata", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock",
        "pipfile.lock", "cargo.lock", "composer.lock", "gemfile.lock", "uv.lock",
    }
)  # fmt: skip


@dataclass(frozen=True)
class _NumberRule:
    rule: Rule
    pattern: re.Pattern[str]
    valid: Callable[[str, str], bool]


NUMBER_RULES = (
    _NumberRule(CARD_RULE, CARD, lambda value, line: _is_card(value)),
    _NumberRule(SSN_RULE, SSN, lambda value, line: value not in FAKE_SSNS),
    _NumberRule(DNI_RULE, DNI, lambda value, line: dni_valid(value)),
    _NumberRule(CPF_RULE, CPF, lambda value, line: cpf_valid(value)),
    _NumberRule(CEDULA_RULE, CEDULA, lambda value, line: bool(CEDULA_CONTEXT.search(line))),
    _NumberRule(PHONE_RULE, PHONE, lambda value, line: _is_phone(value)),
)


class PersonalDataDetector(Detector):
    name = DETECTOR_NAME

    def __init__(self, allowlist: Iterable[str] = ()) -> None:
        #: Addresses or domains meant to be public (config file, #22).
        self.allowlist = frozenset(item.strip().casefold() for item in allowlist if item.strip())

    def handles(self, path: Path) -> bool:
        name = path.name.casefold()
        return name not in SKIPPED_FILES and name.split(".", 1)[0] not in SKIPPED_FILES

    def scan(self, source: SourceFile) -> list[Finding]:
        text = source.text
        line_starts = [0] + [match.end() for match in re.finditer("\n", text)]

        def line_of(offset: int) -> int:
            return bisect.bisect_right(line_starts, offset)

        def line_text(number: int) -> str:
            return source.lines[number - 1] if number <= len(source.lines) else ""

        findings: list[Finding] = []
        covered: list[tuple[int, int]] = []

        def report(rule: Rule, start: int, end: int, value: str) -> None:
            covered.append((start, end))
            findings.append(
                rule.finding(source.path, line_of(start), f"{rule.title}: {mask(value)}")
            )

        prose = source.path.suffix.casefold() in PROSE_EXTENSIONS
        for match in EMAIL.finditer(text) if "@" in text else ():
            local, domain, tld = match.group(1), match.group(2), match.group(3)
            if _email_is_allowed(local, domain, tld, self.allowlist):
                continue
            number = line_of(match.start())
            line_start = line_starts[number - 1]
            line = line_text(number)
            # Credits can span lines: `__author__ = ("Jane <...>",` then `"John <...>")`.
            nearby = "\n".join(line_text(n) for n in range(max(1, number - 5), number + 1))
            if ATTRIBUTION.search(nearby) or line.lstrip().startswith((">>>", "...")):
                continue
            before = text[line_start : match.start()]
            if not prose and COMMENT.search(before + " "):
                continue
            report(EMAIL_RULE, *match.span(), match.group(0))

        for number_rule in NUMBER_RULES:
            if number_rule.rule is PHONE_RULE and "+" not in text:
                continue
            for match in number_rule.pattern.finditer(text):
                start, end = match.span(1)
                if any(start < c_end and c_start < end for c_start, c_end in covered):
                    continue
                value = match.group(1)
                if number_rule.valid(value, line_text(line_of(start))):
                    report(number_rule.rule, start, end, value)

        findings.sort(key=lambda f: f.line)
        return findings
