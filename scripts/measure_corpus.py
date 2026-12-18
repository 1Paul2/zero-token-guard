"""Measure how much the tool finds, and how often it is wrong, on the corpus (issue #178).

    python scripts/measure_corpus.py            # a summary, and the cases that are missed
    python scripts/generate_docs.py             # writes the full table to docs/detection.md

The corpus (tests/corpus/*.toml) holds small pieces of code in pairs: one vulnerable, one that
does the same safely. A vulnerable piece counts as found when a rule reports its CWE with the
default settings, which is what a user sees. A safe piece counts as wrong when anything at all
is reported on it.

Cases the tool is known to miss carry `gap = <issue>`. The tests fail when a case that should
be found is missed, and also when a gap is closed and the mark is still there, so the table
always says the truth.
"""

from __future__ import annotations

import sys
import tomllib
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "tests")]

from conftest import EXAMPLE_ANSWERS, EXAMPLE_VULNS, FakeOsv, FakeRegistry  # noqa: E402
from fakes import expand  # noqa: E402
from zero_token_guard.config import Config  # noqa: E402
from zero_token_guard.detectors.base import SourceFile  # noqa: E402
from zero_token_guard.detectors.packages import osv  # noqa: E402
from zero_token_guard.detectors.packages import registry as packages  # noqa: E402
from zero_token_guard.findings import Finding, at_least  # noqa: E402
from zero_token_guard.runner import scan_source  # noqa: E402
from zero_token_guard.standards import CWE_TOP_25  # noqa: E402

CORPUS = ROOT / "tests" / "corpus"
ISSUES = "https://github.com/1Paul2/zero-token-guard/issues"

#: Short names of the weaknesses that are not in the CWE Top 25.
OTHER_CWES = {
    "CWE-90": "LDAP injection",
    "CWE-95": "Code run with eval",
    "CWE-98": "File of the program chosen by the user",
    "CWE-117": "False lines in a log",
    "CWE-200": "Information shown to anyone",
    "CWE-208": "Signature compared in variable time",
    "CWE-209": "Error details sent to the client",
    "CWE-250": "More privileges than needed",
    "CWE-259": "Password in the code",
    "CWE-295": "Certificate or host not checked",
    "CWE-319": "Password sent without encryption",
    "CWE-321": "Private key in the code",
    "CWE-327": "Broken encryption",
    "CWE-338": "Predictable token",
    "CWE-345": "Webhook without a signature check",
    "CWE-346": "Origin of a message not checked",
    "CWE-347": "Signature not checked",
    "CWE-359": "Personal data in the code",
    "CWE-377": "Unsafe temporary file",
    "CWE-400": "Wait without a limit",
    "CWE-409": "Archive that unpacks to a huge size",
    "CWE-489": "Debug mode on",
    "CWE-494": "Downloaded code run without a check",
    "CWE-532": "Secret in a log",
    "CWE-540": "Original code published",
    "CWE-601": "Open redirect",
    "CWE-611": "XML external entities",
    "CWE-613": "Session that does not expire",
    "CWE-614": "Cookie without Secure",
    "CWE-643": "XPath injection",
    "CWE-636": "Check that passes when it fails",
    "CWE-693": "Protection that is never used",
    "CWE-732": "File or resource open to everyone",
    "CWE-798": "Token or key in the code",
    "CWE-829": "Code from an untrusted source",
    "CWE-915": "Whole request saved (mass assignment)",
    "CWE-916": "Weak password storage",
    "CWE-942": "CORS open to every site",
    "CWE-943": "NoSQL injection",
    "CWE-1004": "Cookie that scripts can read",
    "CWE-1007": "Invisible characters",
    "CWE-1327": "Server open to every address",
    "CWE-1236": "Spreadsheet formula written by the user",
    "CWE-1188": "Unsafe default option",
    "CWE-1321": "Prototype pollution",
    "CWE-1333": "Slow regular expression",
    "CWE-1336": "Template injection",
    "CWE-1357": "Package that cannot be trusted",
    "CWE-1395": "Dependency with known vulnerabilities",
}
CWE_NAMES = CWE_TOP_25 | OTHER_CWES


@dataclass(frozen=True)
class Case:
    language: str
    cwe: str
    name: str
    #: The file name the code is scanned as.
    path: str
    vulnerable: str
    safe: str
    #: The issue that will close this known gap, or None when it must be found.
    gap: int | None = None

    @property
    def label(self) -> str:
        return f"{self.language}: {self.cwe} {self.name}"


def load_cases(folder: Path = CORPUS) -> list[Case]:
    cases = []
    for file in sorted(folder.glob("*.toml")):
        data = tomllib.loads(file.read_text(encoding="utf-8"))
        for raw in data["case"]:
            cases.append(Case(**{"language": data["language"], "path": data["path"], **raw}))
    return cases


def scan(case: Case, code: str) -> list[Finding]:
    """What a user with the default settings sees for `code`. PyPI, npm and OSV are replaced by
    the answers of the test suite: the measurement needs no network."""
    packages._default_registry = FakeRegistry(EXAMPLE_ANSWERS)
    osv._default_database = FakeOsv(EXAMPLE_VULNS)
    config = Config()
    result = scan_source(SourceFile(Path(case.path), expand(code)), config.detectors())
    return at_least(result.findings, config.min_severity)


def is_found(case: Case) -> bool:
    return case.cwe in {finding.cwe for finding in scan(case, case.vulnerable)}


def false_reports(case: Case) -> list[str]:
    return [f"{f.rule_id} line {f.line}" for f in scan(case, case.safe)]


@dataclass(frozen=True)
class Row:
    """One weakness in one language."""

    cwe: str
    language: str
    cases: tuple[Case, ...]
    found: tuple[Case, ...]
    wrong: int

    @property
    def missed(self) -> list[Case]:
        return [case for case in self.cases if case not in self.found]


def measure(cases: Sequence[Case]) -> list[Row]:
    groups: dict[tuple[str, str], list[Case]] = {}
    for case in cases:
        groups.setdefault((case.cwe, case.language), []).append(case)
    return [
        Row(
            cwe,
            language,
            tuple(group),
            tuple(case for case in group if is_found(case)),
            sum(bool(false_reports(case)) for case in group),
        )
        for (cwe, language), group in sorted(
            groups.items(), key=lambda item: (int(item[0][0][4:]), item[0][1])
        )
    ]


def _cell(text: str) -> str:
    """Text that cannot break a Markdown table."""
    return text.replace("|", "&#124;")


def detection_page(rows: Sequence[Row]) -> str:
    """docs/detection.md"""
    total = sum(len(row.cases) for row in rows)
    found = sum(len(row.found) for row in rows)
    wrong = sum(row.wrong for row in rows)
    languages = list(dict.fromkeys(case.language for row in rows for case in row.cases))
    out = [
        "# What the tool finds, and what it misses",
        "",
        "<!-- Generated by scripts/generate_docs.py from tests/corpus/. Do not edit by hand. -->",
        "",
        f"The [corpus](../tests/corpus/) has {total} pairs of small programs: one vulnerable, "
        "and one that does the same safely. With the default settings, the tool reports "
        f"**{found} of the {total} vulnerable programs** and **{wrong} of the {total} safe "
        "ones**.",
        "",
        "This is not a percentage of all the vulnerabilities in the world. Many cases were "
        "added because the tool misses them, so the number starts low on purpose and grows as "
        "the issues are closed. Every missed case links to its issue.",
        "",
        "| Language | Found | Safe code reported |",
        "|---|---|---|",
    ]
    for language in sorted(languages):
        own = [row for row in rows if row.language == language]
        out.append(
            f"| {language} | {sum(len(r.found) for r in own)} of "
            f"{sum(len(r.cases) for r in own)} | {sum(r.wrong for r in own)} |"
        )
    out += [
        "",
        "## By weakness",
        "",
        "| Weakness | Language | Found | Missed |",
        "|---|---|---|---|",
    ]
    for row in rows:
        missed = "<br>".join(
            _cell(case.name) + (f" ([#{case.gap}]({ISSUES}/{case.gap}))" if case.gap else "")
            for case in row.missed
        )
        link = f"https://cwe.mitre.org/data/definitions/{row.cwe[4:]}.html"
        out.append(
            f"| [{row.cwe}]({link}) {CWE_NAMES[row.cwe]} | {row.language} "
            f"| {len(row.found)} of {len(row.cases)} | {missed} |"
        )
    return "\n".join(out) + "\n"


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8")
    rows = measure(load_cases())
    for row in rows:
        for case in row.missed:
            print(f"missed  {case.label}" + (f"  (#{case.gap})" if case.gap else "  NEW"))
        for case in row.cases:
            for report in false_reports(case):
                print(f"wrong   {case.label}  {report}")
    total = sum(len(row.cases) for row in rows)
    print(
        f"\nfound {sum(len(row.found) for row in rows)} of {total} vulnerable programs, "
        f"reported {sum(row.wrong for row in rows)} of {total} safe ones"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
