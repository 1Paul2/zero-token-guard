"""Reads lockfiles, where the indirect dependencies of a project are (#171).

Most packages of a project are not declared by it: they come with the ones it declares, and
only the lockfile names their exact versions. This module reads `package-lock.json` (and
`npm-shrinkwrap.json`), `yarn.lock`, `pnpm-lock.yaml`, `poetry.lock`, `uv.lock` and
`Pipfile.lock` with the standard library: JSON and TOML with their parsers, and the YAML of
pnpm and the format of Yarn line by line, since only a few keys are needed.

For each package it gives the version, the line, how it is downloaded and, when the file
shows it, the dependency of the project that brings it (`via`). `osv.py` checks the versions;
the detector below checks the downloads, without the network:

- ZTG-PKG-005 A package downloaded over plain `http://`, where anyone on the way can change it.
- ZTG-PKG-006 (medium) A package downloaded from an address without a hash to check it.
  Packages from a private registry over HTTPS, with their hash, are fine.
"""

from __future__ import annotations

import json
import re
import tomllib
from collections import deque
from collections.abc import Iterable, Mapping
from dataclasses import dataclass

from zero_token_guard.detectors.base import Detector, SourceFile
from zero_token_guard.detectors.packages.dependencies import NPM, PYPI, normalize_pypi
from zero_token_guard.filters import LOCKFILE_NAMES
from zero_token_guard.findings import Finding, Severity
from zero_token_guard.rules import Rule, register

DETECTOR_NAME = "lockfiles"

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


@dataclass(frozen=True)
class Locked:
    """One package of a lockfile."""

    ecosystem: str
    name: str
    version: str
    line: int
    #: The dependency of the project that brings it; empty when it is one itself or unknown.
    via: str = ""
    #: The address it is downloaded from, when the lockfile writes it.
    url: str = ""
    #: True when the lockfile has a hash to check the download.
    hashed: bool = True


def is_lockfile(name: str) -> bool:
    return name.casefold() in LOCKFILE_NAMES


def locked_packages(source: SourceFile) -> list[Locked]:
    name = source.path.name.casefold()
    readers = {
        "package-lock.json": _from_package_lock,
        "npm-shrinkwrap.json": _from_package_lock,
        "yarn.lock": _from_yarn_lock,
        "pnpm-lock.yaml": _from_pnpm_lock,
        "poetry.lock": _from_poetry_lock,
        "uv.lock": _from_uv_lock,
        "pipfile.lock": _from_pipfile_lock,
    }
    reader = readers.get(name)
    if reader is None:
        return []
    try:
        return reader(source)
    except (ValueError, TypeError, AttributeError, KeyError):
        return []  # a broken or unexpected lockfile: nothing to say about it


def _lines_of(text: str, pattern: re.Pattern[str]) -> dict[str, int]:
    """The line of the first match of `pattern` for each value of its first group."""
    found: dict[str, int] = {}
    line = 1
    position = 0
    for match in pattern.finditer(text):
        line += text.count("\n", position, match.start())
        position = match.start()
        found.setdefault(match.group(1), line)
    return found


def _first_direct(direct: Iterable[str], requires: Mapping[str, Iterable[str]]) -> dict[str, str]:
    """For every package that a direct dependency needs, directly or not, the first direct
    dependency that leads to it (breadth first, in the order of the project)."""
    via: dict[str, str] = {}
    queue = deque((name, name) for name in direct)
    while queue:
        name, root = queue.popleft()
        if name in via:
            continue
        via[name] = root
        queue.extend((child, root) for child in requires.get(name, ()) if child not in via)
    return via


# --- npm --------------------------------------------------------------------------------------

#: `"lodash": {` in a lockfile of version 1, where packages are nested by name.
NPM_TREE_KEY = re.compile(r'^\s*"([^"]+)"\s*:\s*\{', re.MULTILINE)
PACKAGE_LOCK_KEY = re.compile(r'^\s*"((?:[^"]*/)?node_modules/[^"]+)"\s*:\s*\{', re.MULTILINE)
COMMIT = re.compile(r"#[0-9a-f]{40}$")


def _npm_hashed(entry: Mapping[str, object]) -> bool:
    resolved = str(entry.get("resolved") or "")
    if not resolved or entry.get("integrity") or COMMIT.search(resolved):
        return True
    return not resolved.startswith(("http://", "https://"))  # git, file and link entries


def _from_package_lock(source: SourceFile) -> list[Locked]:
    data = json.loads(source.text)
    packages = data.get("packages")
    if isinstance(packages, dict):
        return _from_npm_packages(source, packages)
    dependencies = data.get("dependencies")  # lockfileVersion 1
    found: list[Locked] = []
    if isinstance(dependencies, dict):
        lines = _lines_of(source.text, NPM_TREE_KEY)
        _from_npm_tree(dependencies, "", lines, found)
    return found


def _from_npm_packages(source: SourceFile, packages: dict) -> list[Locked]:
    lines = _lines_of(source.text, PACKAGE_LOCK_KEY)
    project = packages.get("", {})
    direct = [
        name
        for table in ("dependencies", "devDependencies", "optionalDependencies")
        for name in (project.get(table) or {})
    ]
    requires = {}
    for path, entry in packages.items():
        if path and isinstance(entry, dict):
            name = entry.get("name") or path.rsplit("node_modules/", 1)[-1]
            needs = [*(entry.get("dependencies") or {}), *(entry.get("optionalDependencies") or {})]
            requires.setdefault(name, needs)
    via = _first_direct(direct, requires)
    found = []
    for path, entry in packages.items():
        if not path or not isinstance(entry, dict) or "node_modules/" not in path:
            continue
        if entry.get("link") or not isinstance(entry.get("version"), str):
            continue
        name = entry.get("name") or path.rsplit("node_modules/", 1)[-1]
        nested = path.count("node_modules/") > 1
        owner = path.split("node_modules/")[1].rstrip("/") if nested else ""
        root = via.get(owner or name, "")
        found.append(
            Locked(
                NPM,
                name,
                entry["version"],
                lines.get(path, 1),
                via="" if root == name else root,
                url=str(entry.get("resolved") or ""),
                hashed=_npm_hashed(entry),
            )
        )
    return found


def _from_npm_tree(tree: dict, owner: str, lines: dict[str, int], found: list[Locked]) -> None:
    for name, entry in tree.items():
        if not isinstance(entry, dict) or not isinstance(entry.get("version"), str):
            continue
        version = entry["version"]
        if not re.match(r"\d", version):
            continue  # a git or file address instead of a version
        line = lines.get(name, 1)
        found.append(
            Locked(
                NPM,
                name,
                version,
                line,
                via=owner,
                url=str(entry.get("resolved") or ""),
                hashed=_npm_hashed(entry),
            )
        )
        nested = entry.get("dependencies")
        if isinstance(nested, dict):
            _from_npm_tree(nested, owner or name, lines, found)


#: The name in the first spec of a header: `lodash@^4.17.15`, `@babel/core@npm:^7.0.0`.
YARN_HEADER = re.compile(r"^(@?[^@\s\"]+)@")
YARN_FIELD = re.compile(r'^\s+(version|resolved|integrity|checksum|resolution):?\s+"?([^"\n]+)"?')
LOCAL_PROTOCOLS = ("@workspace:", "@link:", "@portal:", "@file:", "@exec:")


def _from_yarn_lock(source: SourceFile) -> list[Locked]:
    found = []
    entry: dict[str, str] = {}
    name, line = "", 0

    def close() -> None:
        version = entry.get("version", "")
        if name and re.match(r"\d", version):
            url = entry.get("resolved", "")
            hashed = bool(entry.get("integrity") or entry.get("checksum")) or "#" in url
            hashed = hashed or not url.startswith(("http://", "https://"))
            found.append(Locked(NPM, name, version, line, url=url, hashed=hashed))

    for number, text in enumerate(source.lines, start=1):
        if text and not text[0].isspace():
            close()
            entry, name, line = {}, "", number
            first = text.rstrip().rstrip(":").split(", ")[0].strip('"')
            header = YARN_HEADER.match(first) if text.rstrip().endswith(":") else None
            if header and not any(p in text for p in LOCAL_PROTOCOLS):
                name, line = header.group(1), number
            continue
        field = YARN_FIELD.match(text)
        if field and name:
            entry.setdefault(field.group(1), field.group(2).strip())
    close()
    return found


PNPM_KEY = re.compile(r"^  '?/?(@?[^@/\s'(]+(?:/[^@/\s'(]+)?)[@/](\d[^\s:'(_]*)[^:]*'?:\s*$")
PNPM_ENTRY = re.compile(r"^  \S.*:\s*$")
PNPM_RESOLUTION = re.compile(r"^\s+resolution:\s*\{(.*)\}")


def _from_pnpm_lock(source: SourceFile) -> list[Locked]:
    found = []
    section = ""
    current: list = []

    def close() -> None:
        if current:
            name, version, line, resolution = current
            url = re.search(r"tarball:\s*'?([^,'}\s]+)", resolution)
            hashed = "integrity:" in resolution or url is None
            found.append(Locked(NPM, name, version, line, url=url.group(1) if url else "",
                                hashed=hashed))  # fmt: skip

    for number, text in enumerate(source.lines, start=1):
        if text and not text[0].isspace():
            close()
            current = []
            section = text.rstrip(":").strip()
            continue
        if section != "packages":
            continue
        if PNPM_ENTRY.match(text):
            close()  # every entry ends the one before, also one from a Git or file address
            key = PNPM_KEY.match(text)
            current = [key.group(1), key.group(2), number, ""] if key else []
            continue
        resolution = PNPM_RESOLUTION.match(text)
        if resolution and current:
            current[3] = resolution.group(1)
    close()
    return found


# --- Python -----------------------------------------------------------------------------------

TOML_PACKAGE = re.compile(r"^\[\[package\]\]\s*$", re.MULTILINE)


def _package_lines(text: str) -> list[int]:
    return [text.count("\n", 0, match.start()) + 2 for match in TOML_PACKAGE.finditer(text)]


def _from_poetry_lock(source: SourceFile) -> list[Locked]:
    data = tomllib.loads(source.text)
    lines = _package_lines(source.text)
    found = []
    for index, package in enumerate(data.get("package") or []):
        if not isinstance(package, dict) or not isinstance(package.get("version"), str):
            continue
        origin = package.get("source") or {}
        kind = origin.get("type") if isinstance(origin, dict) else None
        if kind in {"directory", "file", "git"}:
            continue
        url = str(origin.get("url") or "") if kind in {"url", "legacy"} else ""
        hashed = bool(package.get("files")) or kind != "url"
        line = lines[index] if index < len(lines) else 1
        found.append(
            Locked(
                PYPI,
                normalize_pypi(package["name"]),
                package["version"],
                line,
                url=url,
                hashed=hashed,
            )  # fmt: skip
        )
    return found


def _from_uv_lock(source: SourceFile) -> list[Locked]:
    data = tomllib.loads(source.text)
    lines = _package_lines(source.text)
    packages = [p for p in data.get("package") or [] if isinstance(p, dict)]
    direct: list[str] = []
    requires: dict[str, list[str]] = {}
    for package in packages:
        name = normalize_pypi(str(package.get("name", "")))
        needs = [normalize_pypi(str(d.get("name", ""))) for d in package.get("dependencies") or []]
        origin = package.get("source") or {}
        if "virtual" in origin or "editable" in origin:
            direct += needs
            groups = package.get("dev-dependencies") or {}
            direct += [normalize_pypi(str(d.get("name", ""))) for g in groups.values() for d in g]
        requires[name] = needs
    via = _first_direct(direct, requires)
    found = []
    for index, package in enumerate(data.get("package") or []):
        if not isinstance(package, dict) or not isinstance(package.get("version"), str):
            continue
        origin = package.get("source") or {}
        if not isinstance(origin, dict) or not ({"registry", "url"} & origin.keys()):
            continue  # the project itself, a folder or a Git commit
        name = normalize_pypi(package["name"])
        url = str(origin.get("registry") or origin.get("url") or "")
        files = [package.get("sdist") or {}, *(package.get("wheels") or [])]
        hashed = any(isinstance(f, dict) and f.get("hash") for f in files)
        root = via.get(name, "")
        line = lines[index] if index < len(lines) else 1
        found.append(
            Locked(
                PYPI,
                name,
                package["version"],
                line,
                via="" if root == name else root,
                url=url,
                hashed=hashed,
            )  # fmt: skip
        )
    return found


PIPFILE_KEY = re.compile(r'^\s{8}"([^"]+)"\s*:\s*\{', re.MULTILINE)


def _from_pipfile_lock(source: SourceFile) -> list[Locked]:
    data = json.loads(source.text)
    lines = _lines_of(source.text, PIPFILE_KEY)
    found = []
    for section in ("default", "develop"):
        for name, entry in (data.get(section) or {}).items():
            if not isinstance(entry, dict):
                continue
            version = entry.get("version")
            if not isinstance(version, str) or not version.startswith("=="):
                continue  # git, a path or an editable package
            found.append(
                Locked(
                    PYPI,
                    normalize_pypi(name),
                    version[2:],
                    lines.get(name, 1),
                    hashed=bool(entry.get("hashes")),
                )  # fmt: skip
            )
    return found


# --- the detector -----------------------------------------------------------------------------


class LockfileDetector(Detector):
    """How the packages of a lockfile are downloaded. Works offline."""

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
