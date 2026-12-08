"""What the built-in rules cover in OWASP Top 10:2025 and the CWE Top 25 (issue #39).

The coverage table in the README is generated from this module and the rule registry
(scripts/generate_docs.py), so it always matches the current rules.

An entry is covered when a rule reports that CWE, or a more specific one that MITRE lists as
its child (for example eval injection, CWE-95, is a kind of code injection, CWE-94). Entries
that cannot be found by reading Python or JavaScript code say why. Every other entry has at
least one rule (#46, #47); a test keeps it that way.
"""

from __future__ import annotations

from dataclasses import dataclass

from zero_token_guard.rules import OWASP_TOP_10, Rule, all_rules

CWE_TOP_25_EDITION = "2025"
CWE_TOP_25_URL = "https://cwe.mitre.org/top25/archive/2025/2025_cwe_top25.html"

#: CWE Top 25 (2025), in rank order: CWE -> short name.
CWE_TOP_25: dict[str, str] = {
    "CWE-79": "Cross-site scripting",
    "CWE-89": "SQL injection",
    "CWE-352": "Cross-site request forgery",
    "CWE-862": "Missing authorization",
    "CWE-787": "Out-of-bounds write",
    "CWE-22": "Path traversal",
    "CWE-416": "Use after free",
    "CWE-125": "Out-of-bounds read",
    "CWE-78": "OS command injection",
    "CWE-94": "Code injection",
    "CWE-120": "Classic buffer overflow",
    "CWE-434": "Unrestricted upload of dangerous files",
    "CWE-476": "NULL pointer dereference",
    "CWE-121": "Stack-based buffer overflow",
    "CWE-502": "Deserialization of untrusted data",
    "CWE-122": "Heap-based buffer overflow",
    "CWE-863": "Incorrect authorization",
    "CWE-20": "Improper input validation",
    "CWE-284": "Improper access control",
    "CWE-200": "Exposure of sensitive information",
    "CWE-306": "Missing authentication for a critical function",
    "CWE-918": "Server-side request forgery",
    "CWE-77": "Command injection",
    "CWE-639": "Authorization bypass through a user-controlled key",
    "CWE-770": "Resources allocated without limits",
}

#: More specific CWEs used by our rules that count for a Top 25 entry (MITRE's ChildOf).
CHILDREN: dict[str, tuple[str, ...]] = {
    "CWE-94": ("CWE-95",),  # eval injection
    "CWE-77": ("CWE-78",),  # OS command injection
    "CWE-200": ("CWE-359",),  # private personal information
}

MEMORY_SAFETY = "Memory error of C and C++; Python and JavaScript manage memory themselves"
AUTHORIZATION = "Depends on who may do what in the app; the code alone does not show it"

#: Why an entry cannot be found by reading the code. Everything not covered and not listed
#: here is detectable, and is open work.
OUT_OF_SCOPE: dict[str, str] = {
    "CWE-787": MEMORY_SAFETY,
    "CWE-416": MEMORY_SAFETY,
    "CWE-125": MEMORY_SAFETY,
    "CWE-120": MEMORY_SAFETY,
    "CWE-476": MEMORY_SAFETY,
    "CWE-121": MEMORY_SAFETY,
    "CWE-122": MEMORY_SAFETY,
    "CWE-862": AUTHORIZATION,
    "CWE-863": AUTHORIZATION,
    "CWE-284": AUTHORIZATION,
    "CWE-306": AUTHORIZATION,
    "CWE-639": AUTHORIZATION,
    "CWE-434": "Depends on how the server stores and serves the file; a client file name in a "
    "path is reported as CWE-22",
    "CWE-20": "A whole family of checks, not one line; its concrete cases (injection, path "
    "traversal, SSRF) have rules",
    "CWE-770": "Limits are set in the server, proxy or framework settings, not in the code that "
    "uses the resource",
    "A06": "A flaw in the plan of the app (threat model, business limits), not in a line",
}


@dataclass(frozen=True)
class Coverage:
    entry: str  # "A05" or "CWE-89"
    name: str
    rules: tuple[Rule, ...]
    out_of_scope: str = ""

    @property
    def status(self) -> str:
        if self.rules:
            return "covered"
        return "out of scope" if self.out_of_scope else "not yet"


def owasp_coverage(rules: list[Rule] | None = None) -> list[Coverage]:
    rules = all_rules() if rules is None else rules
    return [
        Coverage(
            entry,
            name,
            tuple(r for r in rules if r.owasp == entry),
            OUT_OF_SCOPE.get(entry, ""),
        )
        for entry, name in OWASP_TOP_10.items()
    ]


def cwe_coverage(rules: list[Rule] | None = None) -> list[Coverage]:
    rules = all_rules() if rules is None else rules
    result = []
    for cwe, name in CWE_TOP_25.items():
        accepted = {cwe, *CHILDREN.get(cwe, ())}
        result.append(
            Coverage(
                cwe,
                name,
                tuple(r for r in rules if r.cwe in accepted),
                OUT_OF_SCOPE.get(cwe, ""),
            )
        )
    return result
