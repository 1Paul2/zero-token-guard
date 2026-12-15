"""Known vulnerabilities in pinned dependencies (issue #48).

When `requirements*.txt`, `pyproject.toml` or `package.json` is edited, every dependency
pinned to one exact version (`jinja2==2.10`, `"lodash": "4.17.15"`) is looked up in the
public OSV database (https://osv.dev), which gathers the advisories of GitHub, PyPI, npm and
others. A version with known vulnerabilities is reported as ZTG-PKG-004.

Version ranges (`>=2.0`, `^4.17.0`) are not checked: which version gets installed depends on
the day, so a warning would often be wrong. Lockfiles (`package-lock.json`, `uv.lock`...)
are checked too (#171): they hold the exact version of every package, also the indirect ones,
and the finding says which dependency of the project brings it when the file shows it. The
check is our own code, written with the standard library: no external scanner is needed.

Privacy (#14): only the ecosystem, name and version of each package leave the machine, in
one request to OSV. This is one of the two modules allowed to use the network
(`privacy.NETWORK_MODULES`). Answers are cached on disk for a day. When OSV cannot be
reached, the check is skipped silently and within the time limit.
"""

from __future__ import annotations

import json
import os
import re
import tempfile
import threading
import time
import tomllib
import urllib.error
import urllib.request
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from zero_token_guard import __version__
from zero_token_guard.detectors.base import Detector, SourceFile
from zero_token_guard.detectors.packages.dependencies import (
    CARGO,
    DECLARING_FILES,
    GO,
    NPM,
    NPM_NAME,
    PACKAGIST,
    PYPI,
    RUBYGEMS,
    Declared,
    declared,
    is_mcp_config,
    is_requirements_file,
    line_of,
    mcp_installs,
    normalize_pypi,
    notebook_installs,
    reads_dependencies,
)
from zero_token_guard.detectors.packages.lockfiles import is_lockfile, locked_packages
from zero_token_guard.findings import Finding, Severity
from zero_token_guard.limits import NETWORK_TIMEOUT
from zero_token_guard.offline import NetworkMemory
from zero_token_guard.rules import Rule, register
from zero_token_guard.session import cache_dir

DETECTOR_NAME = "vulnerabilities"
OSV_URL = "https://api.osv.dev/v1/querybatch"
#: Ecosystem names as OSV writes them.
OSV_ECOSYSTEMS = {
    PYPI: "PyPI",
    NPM: "npm",
    CARGO: "crates.io",
    GO: "Go",
    RUBYGEMS: "RubyGems",
    PACKAGIST: "Packagist",
}

VULNERABLE_RULE = register(
    Rule(
        rule_id="ZTG-PKG-004",
        title="Dependency version has known vulnerabilities",
        severity=Severity.HIGH,
        cwe="CWE-1395",
        owasp="A03",
        fix_hint="upgrade to a version without known vulnerabilities",
        cheat_sheet="Vulnerable_Dependency_Management_Cheat_Sheet",
        detector=DETECTOR_NAME,
    )
)

#: Advisories are added over time, never removed: a day-old answer is still useful.
CACHE_TTL = 24 * 3600
#: At most this many versions per request; the rest are checked on the next edits.
MAX_QUERIES = 100
#: A lockfile has hundreds of versions: one check asks for up to this many. The cache spares
#: the versions checked in the last day, so the rest are asked on the next check.
MAX_LOCKFILE_QUERIES = 1000
#: Versions per request. The requests go out at the same time: one request of 1,000 versions
#: took up to 2.5 seconds, more than the time limit, and four of 250 came back in 1 to 2.
BATCH_SIZE = 250
#: OSV answers larger than this are not read.
MAX_RESPONSE_BYTES = 2_000_000
#: Advisory IDs named in a finding; the rest are counted.
SHOWN_IDS = 3

#: Key of one package version: (ecosystem, name, version).
Key = tuple[str, str, str]


# --- reading pinned versions ------------------------------------------------------------------


@dataclass(frozen=True)
class Pin:
    """A dependency pinned to one exact version."""

    ecosystem: str
    name: str
    version: str
    line: int
    #: The dependency of the project that brings it, when it is an indirect one.
    via: str = ""

    @property
    def key(self) -> Key:
        return (self.ecosystem, self.name, self.version)


#: `name[extras] == 1.2.3 ; marker`: one exact version, no wildcard, no other specifier.
PEP508_PIN = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9._\-]*)\s*(?:\[[^\]]*\])?\s*===?\s*"
    r"([A-Za-z0-9][A-Za-z0-9._+!\-]*)\s*(?:;.*)?$"
)
#: A Poetry version without an operator means that exact version.
POETRY_EXACT = re.compile(r"^\s*(?:==?)?\s*(\d[A-Za-z0-9._+!\-]*)\s*$")
#: npm exact versions: `4.17.15`, `=4.17.15`, `v4.17.15`, `1.0.0-beta.2`.
NPM_EXACT = re.compile(r"^[=v]?(\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.\-+]*)?)$")


# Correccion - Poll: also reads the exact versions of lockfiles (#171)
# Correccion - Poll: also the exact versions installed by a notebook (#156)
# Correccion - Poll: also the packages started by MCP server lists (#175)
def pinned_dependencies(source: SourceFile) -> list[Pin]:
    name = source.path.name.casefold()
    if is_lockfile(name):
        found = [
            Pin(p.ecosystem, p.name, p.version, p.line, p.via) for p in locked_packages(source)
        ]
    elif name == "package.json":
        found = _from_package_json(source)
    elif name == "pyproject.toml":
        found = _from_pyproject(source)
    elif is_requirements_file(source.path):
        found = _from_requirements(source)
    elif name in DECLARING_FILES or source.path.suffix.casefold() in {".py", ".pyw"}:
        found = [pin for item in declared(source) if (pin := _exact(item))]
    elif source.path.suffix.casefold() == ".ipynb":
        found = [
            Pin(w.ecosystem, w.name, w.version, line)
            for w, line in notebook_installs(source)
            if w.version
        ]
    elif is_mcp_config(source.path):
        found = [
            Pin(w.ecosystem, w.name, w.version, line)
            for w, line in mcp_installs(source)
            if w.version
        ]
    else:
        return []
    unique: dict[Key, Pin] = {}
    for pin in found:
        unique.setdefault(pin.key, pin)  # the first line that pins it
    return list(unique.values())


#: `1.2.3`, `v1.2.3` and pre-releases: one version, not a range.
EXACT_VERSION = re.compile(r"^v?(\d+(?:\.\d+)*(?:[-+.][0-9A-Za-z.\-+]*)?)$")


def _exact(item: Declared) -> Pin | None:
    """A pin when the package of a file of #172 asks for one exact version."""
    spec = item.spec.strip()
    if item.ecosystem == PYPI:
        match = PEP508_PIN.match(f"{item.name}{spec}")
        version = match.group(2) if match else None
    elif item.ecosystem == GO:
        version = spec  # go.mod always names one version
    elif item.ecosystem == CARGO:
        version = spec[1:].strip() if spec.startswith("=") else None  # "1.2" means "^1.2"
    elif item.ecosystem == RUBYGEMS:
        version = spec.lstrip("= ") if re.fullmatch(r"=?\s*[\w.\-]+", spec) else None
    else:  # Packagist
        version = spec.lstrip("=v") if EXACT_VERSION.match(spec.lstrip("=")) else None
    if version is None or not EXACT_VERSION.match(version):
        return None
    return Pin(item.ecosystem, item.name, version, item.line)


def _from_requirements(source: SourceFile) -> list[Pin]:
    found = []
    for number, line in enumerate(source.lines, start=1):
        # pip-compile writes `name==1.0 \` and the hashes on the next lines.
        text = line.split(" #", 1)[0].split(" --", 1)[0].strip().rstrip("\\").strip()
        if not text or text.startswith(("#", "-")):
            continue
        match = PEP508_PIN.match(text)
        if match:
            found.append(Pin(PYPI, normalize_pypi(match.group(1)), match.group(2), number))
    return found


def _from_pyproject(source: SourceFile) -> list[Pin]:
    try:
        data = tomllib.loads(source.text)
    except (tomllib.TOMLDecodeError, ValueError):
        return []
    specs: list[str] = []
    project = data.get("project", {})
    if isinstance(project, dict):
        specs += _strings(project.get("dependencies"))
        optional = project.get("optional-dependencies")
        if isinstance(optional, dict):
            for group in optional.values():
                specs += _strings(group)
    groups = data.get("dependency-groups")
    if isinstance(groups, dict):
        for group in groups.values():
            specs += _strings(group)
    tool = data.get("tool")
    uv = tool.get("uv") if isinstance(tool, dict) else None
    if isinstance(uv, dict):
        specs += _strings(uv.get("dev-dependencies"))  # #172
    pairs = [m.groups() for spec in specs if (m := PEP508_PIN.match(spec))]
    poetry = tool.get("poetry", {}) if isinstance(tool, dict) else {}
    if isinstance(poetry, dict):
        for table in ("dependencies", "dev-dependencies"):
            section = poetry.get(table)
            if not isinstance(section, dict):
                continue
            for name, spec in section.items():
                spec = spec.get("version") if isinstance(spec, dict) else spec
                match = POETRY_EXACT.match(spec) if isinstance(spec, str) else None
                if match and name.casefold() != "python":
                    pairs.append((name, match.group(1)))
    return [Pin(PYPI, normalize_pypi(n), v, line_of(source, n)) for n, v in pairs]


def _strings(value: object) -> list[str]:
    return [item for item in value if isinstance(item, str)] if isinstance(value, list) else []


def _from_package_json(source: SourceFile) -> list[Pin]:
    try:
        data = json.loads(source.text)
    except ValueError:
        return []
    if not isinstance(data, dict):
        return []
    found = []
    for table in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
        section = data.get(table)
        if not isinstance(section, dict):
            continue
        for key, spec in section.items():
            if not isinstance(spec, str):
                continue
            name = key
            if spec.startswith("npm:"):  # alias: "my-lodash": "npm:lodash@4.17.15"
                target = spec[4:]
                at = target.rfind("@")
                if at <= 0:
                    continue
                name, spec = target[:at], target[at + 1 :]
            match = NPM_EXACT.match(spec.strip())
            if match and NPM_NAME.match(name):
                found.append(Pin(NPM, name, match.group(1), line_of(source, key)))
    return found


# --- asking OSV -------------------------------------------------------------------------------


class VulnerabilityDatabase(Protocol):
    def query(self, keys: list[Key]) -> dict[Key, tuple[str, ...]] | None:
        """The advisory IDs of each version (empty: none known), or None when the database
        could not be asked."""


class OsvDatabase:
    """Asks OSV over HTTPS with the standard library. Sends only ecosystem, name and version."""

    def __init__(self, timeout: float = NETWORK_TIMEOUT) -> None:
        self.timeout = timeout

    @staticmethod
    def request_body(keys: list[Key]) -> bytes:
        queries = [
            {"package": {"ecosystem": OSV_ECOSYSTEMS[eco], "name": name}, "version": version}
            for eco, name, version in keys
        ]
        return json.dumps({"queries": queries}).encode("utf-8")

    def query(self, keys: list[Key]) -> dict[Key, tuple[str, ...]] | None:
        request = urllib.request.Request(
            OSV_URL,
            data=self.request_body(keys),
            headers={
                "Content-Type": "application/json",
                "User-Agent": f"zero-token-guard/{__version__}",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                body = response.read(MAX_RESPONSE_BYTES + 1)
        except (OSError, ValueError):
            return None  # offline, timeout, HTTP error, DNS or TLS problem: skip silently
        if len(body) > MAX_RESPONSE_BYTES:
            return None
        try:
            return parse_answer(keys, json.loads(body))
        except ValueError:
            return None


def parse_answer(keys: list[Key], data: object) -> dict[Key, tuple[str, ...]] | None:
    """OSV answers one result per query, in the same order: `{"vulns": [{"id": ...}]}`."""
    results = data.get("results") if isinstance(data, dict) else None
    if not isinstance(results, list) or len(results) != len(keys):
        return None
    answers = {}
    for key, result in zip(keys, results, strict=True):
        vulns = result.get("vulns") if isinstance(result, dict) else None
        ids = [v.get("id") for v in vulns or [] if isinstance(v, dict)]
        answers[key] = tuple(i for i in ids if isinstance(i, str) and i)
    return answers


class VulnerabilityCache:
    """OSV answers on disk, in the user's cache folder: package versions and advisory IDs."""

    def __init__(self, path: Path | None) -> None:
        self.path = path
        self.entries: dict[str, dict] = {}
        self.changed = False
        if path is None:
            return
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict) and isinstance(data.get("versions"), dict):
                self.entries = data["versions"]
        except (OSError, ValueError):
            pass

    @classmethod
    def default(cls, env: Mapping[str, str] | None = None) -> VulnerabilityCache:
        folder = cache_dir(env)
        return cls(folder / "vulnerabilities.json" if folder else None)

    @staticmethod
    def _name(key: Key) -> str:
        ecosystem, name, version = key
        return f"{ecosystem}:{name}@{version}"

    def get(self, key: Key, now: float) -> tuple[str, ...] | None:
        entry = self.entries.get(self._name(key))
        if not isinstance(entry, dict) or not isinstance(entry.get("ids"), list):
            return None
        try:
            if now - float(entry.get("checked", 0)) > CACHE_TTL:
                return None
        except (TypeError, ValueError):
            return None
        return tuple(str(i) for i in entry["ids"])

    def put(self, key: Key, ids: tuple[str, ...], now: float) -> None:
        self.entries[self._name(key)] = {"ids": list(ids), "checked": now}
        self.changed = True

    def save(self) -> None:
        if self.path is None or not self.changed:
            return
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp = tempfile.mkstemp(dir=self.path.parent, suffix=".tmp")
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                json.dump({"version": 1, "versions": self.entries}, stream)
            os.replace(tmp, self.path)
        except OSError:
            pass


# --- the detector -----------------------------------------------------------------------------


class VulnerabilitiesDetector(Detector):
    name = DETECTOR_NAME
    reads_large_lockfiles = True

    def __init__(
        self,
        database: VulnerabilityDatabase | None = None,
        cache: VulnerabilityCache | None = None,
        clock=time.time,
        timeout: float = NETWORK_TIMEOUT,
        network: NetworkMemory | None = None,
    ) -> None:
        self.database = database
        self.cache = cache
        self.clock = clock
        self.timeout = timeout
        self.network = network

    def handles(self, path: Path) -> bool:
        return reads_dependencies(path) or is_lockfile(path.name)

    def scan(self, source: SourceFile) -> list[Finding]:
        return self.check(pinned_dependencies(source), source.path)

    # Correccion - Poll: se puede revisar una lista de versiones, sin un archivo de por medio
    def check(self, pins: list[Pin], path: Path) -> list[Finding]:
        """The findings for `pins`, written in the file at `path`."""
        if not pins:
            return []
        cache = self.cache or VulnerabilityCache.default()
        now = self.clock()
        most = MAX_LOCKFILE_QUERIES if is_lockfile(path.name) else MAX_QUERIES

        known: dict[Key, tuple[str, ...] | None] = {}
        to_ask: list[Key] = []
        for pin in pins:
            known[pin.key] = cache.get(pin.key, now)
            if known[pin.key] is None and len(to_ask) < most:
                to_ask.append(pin.key)

        network = self.network or NetworkMemory.default()
        if to_ask and not network.is_offline(now):
            batches = [to_ask[i : i + BATCH_SIZE] for i in range(0, len(to_ask), BATCH_SIZE)]
            answers = self._ask(self.database or default_database(), batches)
            if answers is None:
                network.remember_offline(now)  # spare the next checks the wait
            for key, ids in (answers or {}).items():
                if key in known:
                    known[key] = ids
                    cache.put(key, ids, now)
            cache.save()

        return [self._finding(pin, ids, path) for pin in pins if (ids := known.get(pin.key))]

    # Correccion - Poll: several batches at the same time, so that the hundreds of versions of a
    # lockfile come back within the time limit; one late batch does not lose the others (#171)
    def _ask(self, database: VulnerabilityDatabase, batches: list[list[Key]]):
        """One request per batch, all at the same time, abandoned if they are not back in time
        (DNS has no timeout of its own). None when no batch was answered."""
        answers: list = [None] * len(batches)

        def worker(index: int) -> None:
            try:
                answers[index] = database.query(batches[index])
            except Exception:
                answers[index] = None

        threads = [
            threading.Thread(target=worker, args=(index,), daemon=True, name="ztg-osv")
            for index in range(len(batches))
        ]
        for thread in threads:
            thread.start()
        deadline = time.monotonic() + self.timeout + 0.5
        for thread in threads:
            thread.join(max(0.0, deadline - time.monotonic()))
        answered = [answer for answer in answers if answer is not None]
        if not answered:
            return None
        return {key: ids for answer in answered for key, ids in answer.items()}

    # Correccion - Poll: names the dependency that brings an indirect one (#171)
    @staticmethod
    def _finding(pin: Pin, ids: tuple[str, ...], path: Path) -> Finding:
        shown = ", ".join(ids[:SHOWN_IDS])
        more = f", +{len(ids) - SHOWN_IDS} more" if len(ids) > SHOWN_IDS else ""
        brought = f", brought by {pin.via}" if pin.via else ""
        upgrade = (
            f"update {pin.via}, or {pin.name} alone in the lockfile,"
            if pin.via
            else f"upgrade {pin.name}"
        )
        return VULNERABLE_RULE.finding(
            path,
            pin.line,
            f"{VULNERABLE_RULE.title}: {pin.ecosystem} package {pin.name} {pin.version}"
            f"{brought} ({shown}{more})",
            fix_hint=(
                f"{upgrade} to a version without known vulnerabilities; "
                f"see https://osv.dev/vulnerability/{ids[0]}"
            ),
        )


_default_database: VulnerabilityDatabase | None = None


def default_database() -> VulnerabilityDatabase:
    """The database used when none is given (tests replace it)."""
    global _default_database
    if _default_database is None:
        _default_database = OsvDatabase()
    return _default_database
