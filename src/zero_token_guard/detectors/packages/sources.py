"""Where the packages of a project come from, checked without the network (#171).

- ZTG-PKG-005 A package of a lockfile downloaded over plain `http://`, where anyone on the way
  can change it.
- ZTG-PKG-006 (medium) A package of a lockfile downloaded from an address without a hash to
  check it. Packages from a private registry over HTTPS, with their hash, are fine.
"""

from __future__ import annotations

from zero_token_guard.detectors.base import Detector, SourceFile
from zero_token_guard.detectors.packages.lockfiles import is_lockfile, locked_packages
from zero_token_guard.findings import Finding, Severity
from zero_token_guard.rules import Rule, register

DETECTOR_NAME = "sources"

PLAIN_HTTP_RULE = register(
    Rule(
        rule_id="ZTG-PKG-005",
        title="Package downloaded without encryption",
        severity=Severity.HIGH,
        cwe="CWE-494",
        owasp="A08",
        fix_hint="download it over https:// and generate the lockfile again",
        cheat_sheet="Vulnerable_Dependency_Management_Cheat_Sheet",
        detector=DETECTOR_NAME,
    )
)
NO_HASH_RULE = register(
    Rule(
        rule_id="ZTG-PKG-006",
        title="Package downloaded without an integrity hash",
        severity=Severity.MEDIUM,
        cwe="CWE-494",
        owasp="A08",
        fix_hint=(
            "install it from the registry, or generate the lockfile again so that it records "
            "the hash of the download"
        ),
        cheat_sheet="Vulnerable_Dependency_Management_Cheat_Sheet",
        detector=DETECTOR_NAME,
    )
)


# --- the detector -----------------------------------------------------------------------------


class SourcesDetector(Detector):
    """Where the packages of a project come from. Works offline."""

    name = DETECTOR_NAME
    reads_large_lockfiles = True

    def handles(self, path) -> bool:
        return is_lockfile(path.name)

    def scan(self, source: SourceFile) -> list[Finding]:
        findings = []
        for package in locked_packages(source):
            where = f"{package.ecosystem} package {package.name} {package.version}"
            if package.url.startswith("http://"):
                message = f"{PLAIN_HTTP_RULE.title}: {where} from {_host(package.url)}"
                findings.append(PLAIN_HTTP_RULE.finding(source.path, package.line, message))
            elif not package.hashed:
                message = f"{NO_HASH_RULE.title}: {where} from {_host(package.url)}"
                findings.append(NO_HASH_RULE.finding(source.path, package.line, message))
        return findings


def _host(url: str) -> str:
    """Only the host of the address: the rest can hold a token of a private registry."""
    host = url.split("://", 1)[-1].split("/", 1)[0]
    return host.rsplit("@", 1)[-1] or "an address"
