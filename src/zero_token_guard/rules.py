"""Central rule registry (issue #20).

Every rule explains itself the same way, from one place: ID, title, severity, CWE, OWASP Top
10 category, a one-line fix hint and the OWASP Cheat Sheet to read. Detectors register their
rules here when they are imported, build their findings from them, and the docs (rules page
#38, coverage table #39) are generated from the same data.

All metadata is written from public standards: MITRE CWE, the OWASP Top 10:2025 and the
OWASP Cheat Sheet Series. Nothing is copied from books or proprietary rule sets.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from zero_token_guard.findings import Finding, Severity

OWASP_EDITION = "2025"

#: OWASP Top 10:2025 categories, ID -> name. The page of each category is its ID and name
#: joined with underscores (see `Rule.owasp_url`).
OWASP_TOP_10: dict[str, str] = {
    "A01": "Broken Access Control",
    "A02": "Security Misconfiguration",
    "A03": "Software Supply Chain Failures",
    "A04": "Cryptographic Failures",
    "A05": "Injection",
    "A06": "Insecure Design",
    "A07": "Authentication Failures",
    "A08": "Software or Data Integrity Failures",
    "A09": "Security Logging and Alerting Failures",
    "A10": "Mishandling of Exceptional Conditions",
}

#: Category that lists each CWE in its "List of Mapped CWEs" (OWASP Top 10:2025). A rule
#: whose CWE is here must use this category; a test checks it.
OWASP_BY_CWE: dict[str, str] = {
    "CWE-22": "A01",  # path traversal
    "CWE-78": "A05",  # OS command injection
    "CWE-79": "A05",  # cross-site scripting
    "CWE-89": "A05",  # SQL injection
    "CWE-95": "A05",  # eval injection
    "CWE-200": "A01",  # exposure of sensitive information
    "CWE-259": "A07",  # hard-coded password
    "CWE-295": "A07",  # improper certificate validation
    "CWE-321": "A04",  # hard-coded cryptographic key
    "CWE-327": "A04",  # broken or risky cryptographic algorithm
    "CWE-329": "A04",  # IV that is not random
    "CWE-347": "A04",  # signature not checked
    "CWE-352": "A01",  # cross-site request forgery
    "CWE-359": "A01",  # exposure of private personal information
    "CWE-377": "A01",  # insecure temporary file
    "CWE-427": "A03",  # uncontrolled search path (dependency confusion)
    "CWE-434": "A06",  # upload of dangerous files
    "CWE-489": "A02",  # active debug code
    "CWE-494": "A08",  # download of code without an integrity check
    "CWE-502": "A08",  # deserialization of untrusted data
    "CWE-601": "A01",  # open redirect
    "CWE-613": "A07",  # session that does not expire
    "CWE-636": "A10",  # check that passes when it fails
    "CWE-732": "A01",  # wrong permissions for a file
    "CWE-798": "A07",  # hard-coded credentials
    "CWE-829": "A08",  # functionality from an untrusted control sphere
    "CWE-915": "A08",  # fields of an object changed without control (mass assignment)
    "CWE-916": "A04",  # password hash with too little effort
    "CWE-918": "A01",  # server-side request forgery
    "CWE-1357": "A03",  # reliance on an insufficiently trustworthy component
    "CWE-1395": "A03",  # dependency on a vulnerable third-party component
}

CWE_URL = "https://cwe.mitre.org/data/definitions/{number}.html"
OWASP_URL = "https://owasp.org/Top10/{edition}/{id}_{edition}-{name}/"
CHEAT_SHEET_URL = "https://cheatsheetseries.owasp.org/cheatsheets/{name}.html"

RULE_ID = re.compile(r"^ZTG-[A-Z]+-\d{3}$")
CWE_ID = re.compile(r"^CWE-(\d+)$")
# Correccion - Poll: some OWASP pages have hyphens (Cross-Site_Request_Forgery_Prevention).
CHEAT_SHEET_NAME = re.compile(r"^[A-Za-z0-9_\-]+_Cheat_Sheet$")


@dataclass(frozen=True)
class Rule:
    """What a rule finds and how to fix it. Every field is required."""

    rule_id: str
    title: str
    severity: Severity
    cwe: str
    #: OWASP Top 10:2025 category ID, e.g. "A05".
    owasp: str
    #: One line, shown to Claude: say what to do, not what is wrong.
    fix_hint: str
    #: Page name in the OWASP Cheat Sheet Series, e.g. "SQL_Injection_Prevention_Cheat_Sheet".
    cheat_sheet: str
    #: Name of the detector that owns the rule (as in the config file, #22).
    detector: str

    @property
    def owasp_label(self) -> str:
        """`A05:2025 Injection`."""
        return f"{self.owasp}:{OWASP_EDITION} {OWASP_TOP_10[self.owasp]}"

    @property
    def owasp_url(self) -> str:
        name = OWASP_TOP_10[self.owasp].replace(" ", "_")
        return OWASP_URL.format(edition=OWASP_EDITION, id=self.owasp, name=name)

    @property
    def cwe_url(self) -> str:
        return CWE_URL.format(number=self.cwe.removeprefix("CWE-"))

    @property
    def cheat_sheet_url(self) -> str:
        return CHEAT_SHEET_URL.format(name=self.cheat_sheet)

    def problems(self) -> list[str]:
        """What is missing or malformed (empty when the rule is complete)."""
        found = []
        if not RULE_ID.match(self.rule_id):
            found.append("rule_id must look like ZTG-XX-001")
        for name in ("title", "fix_hint", "detector"):
            value = getattr(self, name)
            if not isinstance(value, str) or not value.strip():
                found.append(f"{name} is empty")
            elif "\n" in value:
                found.append(f"{name} must be one line")
        if not isinstance(self.severity, Severity):
            found.append("severity must be a Severity")
        if not CWE_ID.match(self.cwe or ""):
            found.append("cwe must look like CWE-89")
        if self.owasp not in OWASP_TOP_10:
            found.append("owasp must be an OWASP Top 10:2025 ID such as A05")
        elif OWASP_BY_CWE.get(self.cwe, self.owasp) != self.owasp:
            found.append(f"{self.cwe} belongs to {OWASP_BY_CWE[self.cwe]} in the OWASP Top 10")
        if not CHEAT_SHEET_NAME.match(self.cheat_sheet or ""):
            found.append("cheat_sheet must be an OWASP Cheat Sheet page name")
        return found

    def finding(
        self, file: Path, line: int, message: str = "", fix_hint: str | None = None
    ) -> Finding:
        """A finding of this rule. `message` may hold a masked value (#14); `fix_hint`
        replaces the rule's hint when the context needs a more precise one."""
        return Finding(
            file=file,
            line=line,
            rule_id=self.rule_id,
            title=self.title,
            severity=self.severity,
            message=message or self.title,
            fix_hint=fix_hint or self.fix_hint,
            cwe=self.cwe,
        )

    def finding_from_model(self, file: Path, line: int) -> Finding:
        """A finding whose value is the answer of an AI model (#146): whoever writes part of the
        prompt can choose that text, so it is treated as input of the user."""
        return self.finding(
            file,
            line,
            f"{self.title}: the value is text written by an AI model",
            f"treat the answer of the model as user input; {self.fix_hint}",
        )


_REGISTRY: dict[str, Rule] = {}


def register(rule: Rule) -> Rule:
    """Add `rule` to the registry and return it. IDs must be unique."""
    existing = _REGISTRY.get(rule.rule_id)
    if existing is not None and existing != rule:
        raise ValueError(f"duplicate rule ID {rule.rule_id}")
    _REGISTRY[rule.rule_id] = rule
    return rule


def get_rule(rule_id: str) -> Rule:
    _load_detectors()
    return _REGISTRY[rule_id]


def all_rules() -> list[Rule]:
    """Every built-in rule, sorted by ID."""
    _load_detectors()
    return [_REGISTRY[rule_id] for rule_id in sorted(_REGISTRY)]


def _load_detectors() -> None:
    # Detectors register their rules when imported.
    import zero_token_guard.detectors  # noqa: F401


def rules_markdown(rules: list[Rule] | None = None) -> str:
    """A Markdown table of the rules, for the rules page (#38) and coverage table (#39)."""
    rows = [
        "| ID | Rule | Severity | CWE | OWASP Top 10 | Fix | Read more |",
        "|---|---|---|---|---|---|---|",
    ]
    for rule in all_rules() if rules is None else rules:
        rows.append(
            f"| {rule.rule_id} | {rule.title} | {rule.severity} "
            f"| [{rule.cwe}]({rule.cwe_url}) | [{rule.owasp_label}]({rule.owasp_url}) "
            f"| {rule.fix_hint} | [Cheat Sheet]({rule.cheat_sheet_url}) |"
        )
    return "\n".join(rows) + "\n"
