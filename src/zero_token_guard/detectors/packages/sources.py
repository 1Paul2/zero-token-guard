"""Where the packages of a project come from, checked without the network (#171, #173).

- ZTG-PKG-005 A package downloaded over plain `http://` (or `git://`), where anyone on the way
  can change it: in a lockfile, a `package.json` or a requirements file.
- ZTG-PKG-006 (medium) A package of a lockfile downloaded from an address without a hash to
  check it. Packages from a private registry over HTTPS, with their hash, are fine.
- ZTG-PKG-007 An install script of `package.json` (`preinstall`, `install`, `postinstall`,
  `prepare`) that downloads code and runs it: it runs on every machine that installs the
  project, and the code can change at any time without a change in the project.
- ZTG-PKG-008 (medium) A dependency from Git without a full commit hash, or from an archive
  address without a hash: what is installed can change without a change in the project.
- ZTG-PKG-009 (medium) A dependency of `package.json` that accepts any version (`*`,
  `latest`, an empty string).
- ZTG-PKG-010 (medium) `--extra-index-url` in a requirements file: pip looks up every package
  on PyPI and on the extra index and installs the highest version, so anyone can publish an
  internal name on PyPI and replace the internal package.
"""

from __future__ import annotations

import json
import re

from zero_token_guard.detectors.base import Detector, SourceFile
from zero_token_guard.detectors.packages.dependencies import is_requirements_file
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
        fix_hint="download it over https://, and generate the lockfile again if there is one",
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
INSTALL_SCRIPT_RULE = register(
    Rule(
        rule_id="ZTG-PKG-007",
        title="Install script downloads and runs code",
        severity=Severity.HIGH,
        cwe="CWE-494",
        owasp="A08",
        fix_hint=(
            "ship that code inside the package, or download a fixed version and check its hash "
            "before running it"
        ),
        cheat_sheet="NPM_Security_Cheat_Sheet",
        detector=DETECTOR_NAME,
    )
)
MOVING_SOURCE_RULE = register(
    Rule(
        rule_id="ZTG-PKG-008",
        title="Dependency from an address that can change",
        severity=Severity.MEDIUM,
        cwe="CWE-829",
        owasp="A08",
        fix_hint=(
            "install it from the registry, or pin it to a full commit hash (Git) or to the "
            "sha256 of the archive"
        ),
        cheat_sheet="Vulnerable_Dependency_Management_Cheat_Sheet",
        detector=DETECTOR_NAME,
    )
)
ANY_VERSION_RULE = register(
    Rule(
        rule_id="ZTG-PKG-009",
        title="Dependency that accepts any version",
        severity=Severity.MEDIUM,
        cwe="CWE-1357",
        owasp="A03",
        fix_hint="set a version range, such as ^1.2.0, and keep the lockfile in the project",
        cheat_sheet="NPM_Security_Cheat_Sheet",
        detector=DETECTOR_NAME,
    )
)
EXTRA_INDEX_RULE = register(
    Rule(
        rule_id="ZTG-PKG-010",
        title="Extra package index that a public package can replace",
        severity=Severity.MEDIUM,
        cwe="CWE-427",
        owasp="A03",
        fix_hint=(
            "use --index-url with a private index that also serves PyPI, or pin every "
            "package with --hash"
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

    # Correccion - Poll: also reads package.json and requirements files (#173)
    def handles(self, path) -> bool:
        return (
            is_lockfile(path.name)
            or path.name.casefold() == "package.json"
            or is_requirements_file(path)
        )

    # Correccion - Poll: also reads package.json and requirements files (#173)
    def scan(self, source: SourceFile) -> list[Finding]:
        if source.path.name.casefold() == "package.json":
            return _package_json(source)
        if is_requirements_file(source.path):
            return _requirements(source)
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
    if "://" not in url and "@" in url:  # git@github.com:owner/repo
        return url.rsplit("@", 1)[-1].split(":", 1)[0] or "an address"
    host = url.split("://", 1)[-1].split("/", 1)[0]
    return host.rsplit("@", 1)[-1] or "an address"


# --- package.json -----------------------------------------------------------------------------

#: Scripts that npm, Yarn and pnpm run by themselves when the project is installed.
INSTALL_SCRIPTS = (
    "preinstall", "install", "postinstall", "preprepare", "prepare", "postprepare",
)  # fmt: skip
INSTALLED_TABLES = ("dependencies", "devDependencies", "optionalDependencies")

FETCHER = r"(?:curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)"
INTERPRETER = r"(?:sh|bash|zsh|dash|ksh|node|python[\d.]*|perl|ruby|pwsh|powershell)"
#: A program that runs the code it reads: a whole word (not `zsh-helper`), and not `bash -c`,
#: `python -c` or `perl -e`, which run their own code and read the download as data.
STDIN_RUNNER = (
    r"(?:(?:sh|bash|zsh|dash|ksh|python[\d.]*|pwsh|powershell)"
    r"(?![\w.-])(?!\s+-[A-Za-z]*c[A-Za-z]*\b)"
    r"|(?:perl|ruby|node)(?![\w.-])(?!\s+-[A-Za-z]*[eE][A-Za-z]*\b)"
    r"|(?:iex|Invoke-Expression)(?![\w.-]))"
)
#: Downloaded code handed straight to a program that runs it.
# Correccion - Poll: names that only start like an interpreter, and -c or -e, are not runners;
# `bash -c "$(curl ...)"` is (#162)
PIPED_TO_RUNNER = re.compile(
    rf"\b{FETCHER}\b[^|;&]*\|\s*(?:sudo\s+(?:-\S+\s+)*)?{STDIN_RUNNER}"
    rf"|\b(?:{INTERPRETER}(?:\s+-\w+)*|source|eval)\s+[\"']?(?:<\(|\$\(|`)\s*{FETCHER}\b"
    rf"|\b(?:iex|Invoke-Expression)\b.*\b(?:{FETCHER}|DownloadString)\b",
    re.IGNORECASE,
)
#: Downloaded to a file (`curl -o x.sh`, `wget -O x.sh`), to run that file afterwards.
SAVED_AS = re.compile(rf"\b{FETCHER}\b[^;&|]*?\s(?:-o|-O|--output(?:-document)?)[\s=]+(\S+)")

#: Full commit hash at the end of a Git address: `#<hash>` (npm) or `@<hash>` (pip).
COMMIT = re.compile(r"[#@][0-9a-f]{40}(?:[#&].*)?$", re.IGNORECASE)
GIT_HOSTS = {"github": "github.com", "gitlab": "gitlab.com", "bitbucket": "bitbucket.org",
             "gist": "gist.github.com"}  # fmt: skip
GIT_SHORTHAND = re.compile(r"^[\w.\-]+/[\w.\-]+(?:#.*)?$")  # owner/repo


def _package_json(source: SourceFile) -> list[Finding]:
    try:
        data = json.loads(source.text)
    except ValueError:
        return []
    if not isinstance(data, dict):
        return []
    findings = []
    scripts = data.get("scripts")
    if isinstance(scripts, dict):
        for name in INSTALL_SCRIPTS:
            command = scripts.get(name)
            if isinstance(command, str) and downloads_and_runs(command):
                url = re.search(r"https?://\S+", command)
                where = f"{name} runs code from {_host(url.group()) if url else 'the network'}"
                line = _json_line(source, "scripts", name)
                message = f"{INSTALL_SCRIPT_RULE.title}: {where}"
                findings.append(INSTALL_SCRIPT_RULE.finding(source.path, line, message))
    for table in INSTALLED_TABLES:
        section = data.get(table)
        if not isinstance(section, dict):
            continue
        for name, spec in section.items():
            if not isinstance(spec, str):
                continue
            rule, detail = _npm_source(spec.strip())
            if rule is not None:
                message = f"{rule.title}: npm package {name} {detail}"
                findings.append(rule.finding(source.path, _json_line(source, table, name), message))
    return findings


def downloads_and_runs(command: str) -> bool:
    if PIPED_TO_RUNNER.search(command):
        return True
    for saved in SAVED_AS.finditer(command):
        file = re.escape(saved.group(1).strip("\"'"))
        after = command[saved.end() :]
        runs = rf"(?:\b{INTERPRETER}\s+|chmod\s+\S+\s+|\./|\.\\|\bsource\s+)[\"']?{file}(?![\w.])"
        if re.search(runs, after, re.IGNORECASE):
            return True
    return False


def _npm_source(spec: str) -> tuple[Rule | None, str]:
    """The rule a `package.json` version breaks, and the words that explain it."""
    lowered = spec.casefold()
    if lowered in {"*", "latest", "", "x"}:
        return ANY_VERSION_RULE, f"accepts any version ({spec or 'empty'})"
    if lowered.startswith(("http://", "git://", "git+http://")):
        return PLAIN_HTTP_RULE, f"from {_host(spec)}"
    prefix = lowered.split(":", 1)[0]
    git = (
        lowered.startswith(("git+", "git@"))
        or prefix in GIT_HOSTS
        or GIT_SHORTHAND.match(spec) is not None
    )
    if git:
        if COMMIT.search(spec):
            return None, ""
        host = GIT_HOSTS.get(prefix) or (_host(spec) if "@" in spec or "://" in spec else None)
        return MOVING_SOURCE_RULE, f"from Git ({host or 'github.com'}) without a commit hash"
    if lowered.startswith("https://"):
        return MOVING_SOURCE_RULE, f"from an archive at {_host(spec)}"
    return None, ""


def _json_line(source: SourceFile, table: str, key: str) -> int:
    """The line of `"key"` inside `"table"`, or of the table when the key is not found."""
    start = re.search(rf'"{re.escape(table)}"\s*:', source.text)
    begin = start.end() if start else 0
    found = re.compile(rf'"{re.escape(key)}"\s*:').search(source.text, begin)
    at = found.start() if found else (start.start() if start else 0)
    return source.text.count("\n", 0, at) + 1


# --- requirements files -----------------------------------------------------------------------

INDEX_OPTION = re.compile(
    r"^(?:-i|--index-url|--extra-index-url|-f|--find-links)(?:\s+|=)(\S+)", re.IGNORECASE
)
PUBLIC_INDEXES = ("pypi.org", "pypi.python.org", "files.pythonhosted.org")
VCS = ("git+", "hg+", "svn+", "bzr+")
NAMED_URL = re.compile(r"^[A-Za-z0-9][\w.\-]*(?:\[[^\]]*\])?\s*@\s*(\S.*)$")  # name @ url
ARCHIVE_HASH = re.compile(r"#(?:sha256|sha384|sha512)=[0-9a-f]+", re.IGNORECASE)


def _requirements(source: SourceFile) -> list[Finding]:
    findings = []
    extra: list[tuple[int, str]] = []
    index = "pypi.org"
    requirements = 0
    for number, line in enumerate(source.lines, start=1):
        text = re.split(r"(?:^|\s)#", line, maxsplit=1)[0].strip()
        if not text:
            continue
        option = INDEX_OPTION.match(text)
        if option:
            url = option.group(1)
            if url.casefold().startswith("http://"):
                message = f"{PLAIN_HTTP_RULE.title}: packages from {_host(url)}"
                findings.append(PLAIN_HTTP_RULE.finding(source.path, number, message))
            elif text.casefold().startswith("--extra-index-url"):
                extra.append((number, url))
            elif text.casefold().startswith(("-i", "--index-url")):
                index = _host(url).casefold()
            continue
        if text.startswith("-") and not text.startswith(("-e", "--editable")):
            continue
        requirements += 1
        address = _address(text)
        if address is None:
            continue
        lowered = address.casefold()
        if lowered.startswith(("http://", "git://", "git+http://", "git+git://")):
            message = f"{PLAIN_HTTP_RULE.title}: a package from {_host(address)}"
            findings.append(PLAIN_HTTP_RULE.finding(source.path, number, message))
        elif lowered.startswith(VCS):
            if not COMMIT.search(address.split("#", 1)[0]):
                where = f"a package from Git ({_host(address)}) without a commit hash"
                message = f"{MOVING_SOURCE_RULE.title}: {where}"
                findings.append(MOVING_SOURCE_RULE.finding(source.path, number, message))
        elif lowered.startswith("https://") and not (
            ARCHIVE_HASH.search(address) or "--hash" in text
        ):
            message = f"{MOVING_SOURCE_RULE.title}: an archive from {_host(address)} without a hash"
            findings.append(MOVING_SOURCE_RULE.finding(source.path, number, message))
    for number, url in extra:
        hosts = {index, _host(url).casefold()}
        if requirements and len(hosts) > 1 and not hosts <= set(PUBLIC_INDEXES):
            where = f"packages are looked up on {index} and on {_host(url)}"
            message = f"{EXTRA_INDEX_RULE.title}: {where}"
            findings.append(EXTRA_INDEX_RULE.finding(source.path, number, message))
    return findings


def _address(text: str) -> str | None:
    """The address a requirement is installed from: `name @ url`, `-e url` or a bare `url`."""
    text = re.sub(r"^(?:-e|--editable)(?:\s+|=)", "", text)
    named = NAMED_URL.match(text)
    words = (named.group(1) if named else text).split(";", 1)[0].split()
    return words[0] if words and "://" in words[0] else None
