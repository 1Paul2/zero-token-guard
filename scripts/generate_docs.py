"""Generate the documentation pages that come from the rule registry (issue #38).

    python scripts/generate_docs.py           # write the pages
    python scripts/generate_docs.py --check   # exit 1 if a page is out of date (CI, tests)

- docs/rules.md: every rule, with its CWE, OWASP category, severity, the line it flags in
  its vulnerable example (tests/rules/<ID>/) and how to fix it.
- README.md, between the coverage markers: what the rules cover in OWASP Top 10:2025 and the
  CWE Top 25 (#39). The rest of the README is written by hand.
- docs/detection.md: what the tool finds and misses on the corpus (#178).

The examples keep their `@@NAME@@` placeholders, shown as `<NAME>`: the repository never
contains a complete token, not even in the documentation.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "tests"), str(ROOT / "scripts")]

from measure_corpus import detection_page, load_cases, measure  # noqa: E402

from conftest import EXAMPLE_ANSWERS, EXAMPLE_VULNS, FakeOsv, FakeRegistry  # noqa: E402
from fakes import expand  # noqa: E402
from zero_token_guard.detectors import SourceFile, default_detectors  # noqa: E402
from zero_token_guard.detectors.packages import osv  # noqa: E402
from zero_token_guard.detectors.packages import registry as packages  # noqa: E402
from zero_token_guard.rules import Rule, all_rules  # noqa: E402
from zero_token_guard.standards import (  # noqa: E402
    CWE_TOP_25_EDITION,
    CWE_TOP_25_URL,
    Coverage,
    cwe_coverage,
    owasp_coverage,
)

EXAMPLES = ROOT / "tests" / "rules"
RULES_PAGE = ROOT / "docs" / "rules.md"
DETECTION_PAGE = ROOT / "docs" / "detection.md"
README = ROOT / "README.md"

DETECTORS = {
    "secrets": "Secrets",
    "personal-data": "Personal data",
    "packages": "Dependencies",
    "vulnerabilities": "Known vulnerabilities in dependencies",
    "sources": "Package sources",
    "python": "Python code",
    "javascript": "JavaScript and TypeScript code",
    "php": "PHP code",
    "go": "Go code",
    "java": "Java and Kotlin code",
    "csharp": "C# code",
    "ruby": "Ruby code",
    "templates": "HTML templates",
    "workflows": "GitHub Actions workflows",
    "containers": "Dockerfile, Compose and Kubernetes",
    "supabase": "Supabase migrations",
    "firebase": "Firebase security rules",
    "terraform": "Terraform",
    "shell": "Shell scripts",
    "agent-config": "Agent settings",
    "hidden-text": "Hidden and misleading text",
}
FENCES = {
    ".py": "python", ".js": "javascript", ".ts": "typescript", ".json": "json",
    ".yml": "yaml", ".yaml": "yaml", ".tf": "hcl", ".sql": "sql",
    ".php": "php", ".go": "go", ".java": "java", ".kt": "kotlin", ".cs": "csharp", ".rb": "ruby",
    ".sh": "bash", ".ps1": "powershell",
}  # fmt: skip
PLACEHOLDER = re.compile(r"@@([A-Z0-9_]+)@@")


# Correccion - Poll: a "+" after the "@" stands for a folder separator (#157)
def scanned_name(path: Path) -> str:
    """`vulnerable@package.json` is scanned as `package.json`, and
    `vulnerable@.github+workflows+ci.yml` as `.github/workflows/ci.yml` (see
    tests/rules/README.md)."""
    return path.name.split("@", 1)[1].replace("+", "/") if "@" in path.name else path.name


def flagged_line(rule: Rule) -> tuple[Path, str] | None:
    """The first line of the rule's vulnerable example that the rule reports."""
    # The example answers stand in for PyPI, npm and OSV: generating docs needs no network.
    packages._default_registry = FakeRegistry(EXAMPLE_ANSWERS)
    osv._default_database = FakeOsv(EXAMPLE_VULNS)
    for path in sorted((EXAMPLES / rule.rule_id).glob("vulnerable*")):
        raw = path.read_text(encoding="utf-8")
        source = SourceFile(Path(scanned_name(path)), expand(raw))
        for detector in default_detectors():
            if not detector.handles(source.path):
                continue
            lines = sorted(f.line for f in detector.scan(source) if f.rule_id == rule.rule_id)
            if lines:
                line = raw.splitlines()[lines[0] - 1].strip()
                return path, PLACEHOLDER.sub(r"<\1>", line)
    return None


def rule_section(rule: Rule) -> list[str]:
    lines = [
        f"### {rule.rule_id} {rule.title}",
        "",
        f"- **Severity:** {rule.severity}",
        f"- **CWE:** [{rule.cwe}]({rule.cwe_url})",
        f"- **OWASP Top 10:2025:** [{rule.owasp_label}]({rule.owasp_url})",
    ]
    example = flagged_line(rule)
    if example:
        path, line = example
        fence = FENCES.get(Path(scanned_name(path)).suffix, "text")
        where = path.relative_to(ROOT).as_posix()
        lines += [
            f"- **Vulnerable example** ([`{where}`](../{where})):",
            "",
            f"  ```{fence}",
            f"  {line}",
            "  ```",
            "",
        ]
    lines += [
        f"- **How to fix:** {rule.fix_hint}. See the [OWASP Cheat Sheet]({rule.cheat_sheet_url}).",
        "",
    ]
    return lines


def anchor(rule: Rule) -> str:
    """The GitHub anchor of a rule's heading."""
    text = f"{rule.rule_id} {rule.title}".casefold()
    text = re.sub(r"[^\w\- ]", "", text)
    return text.replace(" ", "-")


def rules_page() -> str:
    rules = all_rules()
    out = [
        "# Rules",
        "",
        "<!-- Generated by scripts/generate_docs.py from the rule registry. Do not edit by",
        "     hand: change the rule, then run `python scripts/generate_docs.py`. -->",
        "",
        f"zero-token-guard has {len(rules)} built-in rules in {len(DETECTORS)} detectors. Each "
        "one is mapped to a [CWE](https://cwe.mitre.org/) weakness and an "
        "[OWASP Top 10:2025](https://owasp.org/Top10/2025/) category.",
        "",
        "Findings below the `min_severity` setting (default `high`) are not reported. To accept "
        "a finding, add `ztg-ignore: <rule ID or CWE>` in a comment on the flagged line or "
        "the line above it.",
        "",
        "The examples come from the rule test suite in [`tests/rules/`](../tests/rules/). "
        "Secrets are shown as `<NAME>` placeholders.",
        "",
        "## Summary",
        "",
        "| ID | Detects | Severity | CWE | OWASP Top 10:2025 |",
        "|---|---|---|---|---|",
    ]
    for rule in rules:
        out.append(
            f"| [{rule.rule_id}](#{anchor(rule)}) | {rule.title} | {rule.severity} "
            f"| {rule.cwe} | {rule.owasp_label} |"
        )
    for detector, heading in DETECTORS.items():
        out += ["", f"## {heading}", ""]
        for rule in rules:
            if rule.detector == detector:
                out += rule_section(rule)
    return "\n".join(out).rstrip("\n") + "\n"


# --- coverage table in the README (#39) -------------------------------------------------------

COVERAGE_START = "<!-- coverage:start (generated by scripts/generate_docs.py) -->"
COVERAGE_END = "<!-- coverage:end -->"
STATUS = {"covered": "Covered", "not yet": "Not yet", "out of scope": "Out of scope"}
#: Where the missing entries are tracked.
OWASP_ISSUE = "[#46](https://github.com/1Paul2/zero-token-guard/issues/46)"
CWE_ISSUE = "[#47](https://github.com/1Paul2/zero-token-guard/issues/47)"


def rule_links(rules: tuple[Rule, ...]) -> str:
    if len(rules) <= 4:
        return ", ".join(f"[{r.rule_id}](docs/rules.md#{anchor(r)})" for r in rules)
    groups: dict[str, int] = {}
    for rule in rules:
        prefix = rule.rule_id.rsplit("-", 1)[0]
        groups[prefix] = groups.get(prefix, 0) + 1
    parts = ", ".join(f"{prefix} ×{count}" for prefix, count in groups.items())
    return f"[{len(rules)} rules](docs/rules.md): {parts}"


def coverage_row(item: Coverage, label: str, planned: str) -> str:
    if item.rules:
        note = rule_links(item.rules)
    else:
        note = item.out_of_scope or f"Planned in {planned}"
    return f"| {label} | {STATUS[item.status]} | {note} |"


def coverage_block() -> str:
    owasp, cwe = owasp_coverage(), cwe_coverage()

    def count(items: list[Coverage], status: str) -> int:
        return sum(item.status == status for item in items)

    out = [
        COVERAGE_START,
        "",
        f"**OWASP Top 10:2025**: {count(owasp, 'covered')} of {len(owasp)} categories covered.",
        "",
        "| Category | Status | Rules or reason |",
        "|---|---|---|",
    ]
    out += [coverage_row(item, f"{item.entry} {item.name}", OWASP_ISSUE) for item in owasp]
    out += [
        "",
        f"**[CWE Top 25 ({CWE_TOP_25_EDITION})]({CWE_TOP_25_URL})**: "
        f"{count(cwe, 'covered')} of {len(cwe)} covered; the other "
        f"{count(cwe, 'out of scope')} cannot be found reliably by reading Python or "
        "JavaScript code (the reason is in the table).",
        "",
        "| # | Weakness | Status | Rules or reason |",
        "|---|---|---|---|",
    ]
    out += [
        coverage_row(item, f"{rank} | {item.entry} {item.name}", CWE_ISSUE)
        for rank, item in enumerate(cwe, 1)
    ]
    return "\n".join([*out, "", COVERAGE_END])


def readme(current: str | None) -> str:
    """The README with its coverage block replaced; the rest is written by hand."""
    text = current or ""
    start, end = text.find(COVERAGE_START), text.find(COVERAGE_END)
    if start == -1 or end == -1:
        raise SystemExit(f"README.md: add the {COVERAGE_START} and {COVERAGE_END} markers")
    return text[:start] + coverage_block() + text[end + len(COVERAGE_END) :]


PAGES = {
    RULES_PAGE: lambda current: rules_page(),
    DETECTION_PAGE: lambda current: detection_page(measure(load_cases())),
    README: readme,
}


def main(argv: list[str]) -> int:
    stale = []
    for path, build in PAGES.items():
        current = path.read_text(encoding="utf-8") if path.exists() else None
        text = build(current)
        if current == text:
            continue
        if "--check" in argv:
            stale.append(path.relative_to(ROOT).as_posix())
        else:
            path.write_text(text, encoding="utf-8", newline="\n")
            print(f"wrote {path.relative_to(ROOT).as_posix()}")
    if stale:
        print(f"out of date: {', '.join(stale)}; run python scripts/generate_docs.py")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
