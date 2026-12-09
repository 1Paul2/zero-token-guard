"""Hallucinated package detector (issue #17). Idea credited to slopcheck in NOTICE.

AI agents sometimes add dependencies that do not exist. That is a security problem, not
just a broken install: attackers register those invented names with malware
("slopsquatting"), and misspelled names of popular packages ("typosquatting").

When `requirements*.txt`, `pyproject.toml` or `package.json` is edited, every dependency is
checked:
- ZTG-PKG-001: the registry (PyPI or npm) does not know the package;
- ZTG-PKG-002: the package exists but is very new (first release in the last 30 days, or a
  single release in the last 6 months), as an invented name registered by an attacker is;
- ZTG-PKG-003: the name is one typo away from a popular package, and the package is not
  well established.

Privacy (#14): only package names leave the machine, sent to the public registries. This is
one of the two modules allowed to use the network (`privacy.NETWORK_MODULES`).
Answers are cached on disk; well-known packages are never looked up. When the registry
cannot be reached, the check is skipped silently and within the time limit.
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
import urllib.parse
import urllib.request
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Protocol

from zero_token_guard import __version__
from zero_token_guard.detectors.base import Detector, SourceFile
from zero_token_guard.findings import Finding, Severity
from zero_token_guard.limits import NETWORK_TIMEOUT
from zero_token_guard.offline import NetworkMemory
from zero_token_guard.rules import Rule, register
from zero_token_guard.session import cache_dir

DETECTOR_NAME = "packages"
PYPI = "pypi"
NPM = "npm"


def _register(rule_id: str, title: str, fix_hint: str) -> Rule:
    return register(
        Rule(
            rule_id=rule_id,
            title=title,
            severity=Severity.HIGH,
            cwe="CWE-1357",
            owasp="A03",
            fix_hint=fix_hint,
            cheat_sheet="Software_Supply_Chain_Security_Cheat_Sheet",
            detector=DETECTOR_NAME,
        )
    )


MISSING_RULE = _register(
    "ZTG-PKG-001",
    "Package does not exist",
    "check the exact name on the registry; it may be invented, do not publish or install it",
)
NEW_RULE = _register(
    "ZTG-PKG-002",
    "Package is very new",
    "check who published it and that it is the package you meant before installing it",
)
TYPO_RULE = _register(
    "ZTG-PKG-003",
    "Name close to a popular package",
    "check the spelling against the popular package before installing it",
)

#: A package younger than this is "very new".
NEW_PACKAGE_AGE = 30 * 24 * 3600
#: A package with a single release younger than this is also "very new".
SINGLE_RELEASE_AGE = 180 * 24 * 3600
#: A package at least this old with at least this many releases is "well established".
ESTABLISHED_AGE = 365 * 24 * 3600
ESTABLISHED_RELEASES = 5

#: Cache lifetime: names that exist rarely disappear; missing names may be registered soon.
CACHE_TTL_FOUND = 7 * 24 * 3600
CACHE_TTL_MISSING = 24 * 3600

#: At most this many registry requests per edit; the rest are checked on the next edits.
MAX_LOOKUPS = 25
#: Registry answers larger than this are not read: only long-lived packages have them.
MAX_RESPONSE_BYTES = 5_000_000

# Popular packages: never looked up, and the reference for typo checks. Names only, written
# for this project (PEP 503 normalized for PyPI).
POPULAR = {
    PYPI: frozenset(
        """
        aiohttp alembic anthropic anyio attrs beautifulsoup4 black boto3 botocore celery
        certifi cffi charset-normalizer click colorama coverage cryptography django
        djangorestframework docker fastapi filelock flake8 flask gunicorn h11 httpcore httpx
        huggingface-hub idna importlib-metadata iniconfig isort jinja2 jmespath joblib
        jsonschema keras langchain lxml markdown markupsafe matplotlib mock mypy networkx nltk
        numpy openai opencv-python openpyxl packaging pandas paramiko pillow pip platformdirs
        pluggy poetry psutil psycopg psycopg2 psycopg2-binary pyarrow pycparser pydantic
        pydantic-core pygments pyjwt pylint pymongo pymysql pyopenssl pyparsing pytest
        pytest-asyncio pytest-cov pytest-mock python-dateutil python-dotenv pytz pyyaml redis
        requests rich ruff s3transfer scikit-learn scipy seaborn selenium setuptools six
        sqlalchemy starlette sympy tensorflow tomli torch torchvision tqdm transformers typer
        typing-extensions tzdata urllib3 uvicorn virtualenv websockets werkzeug wheel xlrd
        """.split()
    ),
    NPM: frozenset(
        """
        @angular/core @babel/core @nestjs/core @prisma/client @types/node @types/react
        @vitejs/plugin-react angular axios babel-loader bcrypt body-parser chalk cheerio
        classnames commander cookie-parser cors cross-env css-loader date-fns dayjs debug
        dotenv eslint eslint-config-prettier express express-session fs-extra glob graphql
        helmet husky inquirer jest jquery jsonwebtoken lodash moment mongodb mongoose morgan
        multer mysql mysql2 next node-fetch nodemon openai passport pg prettier prisma
        react react-dom react-router react-router-dom redis redux request rimraf rxjs sass
        semver sequelize socket.io styled-components supertest tailwindcss ts-node tslib
        typescript underscore uuid validator vite vue webpack webpack-cli winston ws yargs zod
        """.split()
    ),
}


@dataclass(frozen=True)
class PackageInfo:
    """What the registry says about a package. `first_release` is a Unix time."""

    exists: bool
    first_release: float | None = None
    releases: int = 0


class Registry(Protocol):
    def lookup(self, ecosystem: str, name: str) -> PackageInfo | None:
        """The package's info, or None when the registry could not be asked."""


class HttpRegistry:
    """Asks PyPI and npm over HTTPS with the standard library. Sends only the name."""

    def __init__(self, timeout: float = NETWORK_TIMEOUT) -> None:
        self.timeout = timeout

    def lookup(self, ecosystem: str, name: str) -> PackageInfo | None:
        quoted = urllib.parse.quote(name, safe="@")
        url = (
            f"https://pypi.org/pypi/{quoted}/json"
            if ecosystem == PYPI
            else f"https://registry.npmjs.org/{quoted.replace('/', '%2F')}"
        )
        request = urllib.request.Request(
            url, headers={"User-Agent": f"zero-token-guard/{__version__}"}
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                body = response.read(MAX_RESPONSE_BYTES + 1)
        except urllib.error.HTTPError as error:
            return PackageInfo(exists=False) if error.code == 404 else None
        except (OSError, ValueError):
            return None  # offline, timeout, DNS or TLS problem: skip silently
        if len(body) > MAX_RESPONSE_BYTES:
            return PackageInfo(exists=True, first_release=0.0, releases=ESTABLISHED_RELEASES)
        try:
            data = json.loads(body)
        except ValueError:
            return None
        return _parse_pypi(data) if ecosystem == PYPI else _parse_npm(data)


def _timestamp(value: object) -> float | None:
    if not isinstance(value, str):
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def _parse_pypi(data: object) -> PackageInfo | None:
    if not isinstance(data, dict) or not isinstance(data.get("releases"), dict):
        return None
    releases = data["releases"]
    times = [
        stamp
        for files in releases.values()
        if isinstance(files, list)
        for file in files
        if isinstance(file, dict)
        and (stamp := _timestamp(file.get("upload_time_iso_8601") or file.get("upload_time")))
    ]
    return PackageInfo(True, min(times) if times else None, len(releases))


def _parse_npm(data: object) -> PackageInfo | None:
    if not isinstance(data, dict):
        return None
    times = data.get("time") if isinstance(data.get("time"), dict) else {}
    versions = data.get("versions") if isinstance(data.get("versions"), dict) else {}
    return PackageInfo(True, _timestamp(times.get("created")), len(versions))


class PackageCache:
    """Registry answers on disk, in the user's cache folder. Holds only names and dates."""

    def __init__(self, path: Path | None) -> None:
        self.path = path
        self.entries: dict[str, dict] = {}
        self.changed = False
        if path is None:
            return
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict) and isinstance(data.get("packages"), dict):
                self.entries = data["packages"]
        except (OSError, ValueError):
            pass

    @classmethod
    def default(cls, env: Mapping[str, str] | None = None) -> PackageCache:
        folder = cache_dir(env)
        return cls(folder / "packages.json" if folder else None)

    def get(self, ecosystem: str, name: str, now: float) -> PackageInfo | None:
        entry = self.entries.get(f"{ecosystem}:{name}")
        if not isinstance(entry, dict):
            return None
        ttl = CACHE_TTL_FOUND if entry.get("exists") else CACHE_TTL_MISSING
        if now - float(entry.get("checked", 0)) > ttl:
            return None
        return PackageInfo(
            bool(entry.get("exists")), entry.get("first_release"), int(entry.get("releases", 0))
        )

    def put(self, ecosystem: str, name: str, info: PackageInfo, now: float) -> None:
        self.entries[f"{ecosystem}:{name}"] = {
            "exists": info.exists,
            "first_release": info.first_release,
            "releases": info.releases,
            "checked": now,
        }
        self.changed = True

    def save(self) -> None:
        if self.path is None or not self.changed:
            return
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp = tempfile.mkstemp(dir=self.path.parent, suffix=".tmp")
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                json.dump({"version": 1, "packages": self.entries}, stream)
            os.replace(tmp, self.path)
        except OSError:
            pass


# --- reading dependency files -----------------------------------------------------------------


@dataclass(frozen=True)
class Dependency:
    ecosystem: str
    name: str
    line: int


REQUIREMENT_NAME = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._\-]*)")
PEP508_NAME = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._\-]*)")
NPM_NAME = re.compile(r"^(?:@[a-z0-9][\w.\-]*/)?[a-z0-9][\w.\-]*$")
#: npm version specs that do not come from the registry.
NPM_NON_REGISTRY = ("file:", "link:", "workspace:", "git", "http:", "https:", "github:", "portal:")


def normalize_pypi(name: str) -> str:
    """PEP 503: `Django_REST.framework` -> `django-rest-framework`."""
    return re.sub(r"[-_.]+", "-", name).lower()


def is_requirements_file(path: Path) -> bool:
    name = path.name.casefold()
    return name.startswith("requirements") and name.endswith((".txt", ".in"))


def dependencies(source: SourceFile) -> list[Dependency]:
    name = source.path.name.casefold()
    if name == "package.json":
        return _from_package_json(source)
    if name == "pyproject.toml":
        return _from_pyproject(source)
    if is_requirements_file(source.path):
        return _from_requirements(source)
    return []


def _from_requirements(source: SourceFile) -> list[Dependency]:
    found = []
    for number, line in enumerate(source.lines, start=1):
        text = line.split(" #", 1)[0].strip()
        if not text or text.startswith(("#", "-", ".", "/")) or "://" in text or " @ " in text:
            continue
        match = REQUIREMENT_NAME.match(text)
        if match:
            found.append(Dependency(PYPI, normalize_pypi(match.group(1)), number))
    return found


def _line_of(source: SourceFile, name: str) -> int:
    """The first line that mentions `name` as a quoted string or a TOML key."""
    pattern = re.compile(
        rf"""(?:["']|^\s*){re.escape(name)}(?![\w.\-/])""", re.IGNORECASE | re.MULTILINE
    )
    match = pattern.search(source.text)
    return source.text.count("\n", 0, match.start()) + 1 if match else 1


def _from_pyproject(source: SourceFile) -> list[Dependency]:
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
    names = [m.group(1) for spec in specs if (m := PEP508_NAME.match(spec))]
    poetry = data.get("tool", {}).get("poetry", {}) if isinstance(data.get("tool"), dict) else {}
    if isinstance(poetry, dict):
        for table in ("dependencies", "dev-dependencies"):
            if isinstance(poetry.get(table), dict):
                names += [key for key in poetry[table] if key.casefold() != "python"]
    unique = dict.fromkeys(names)
    return [Dependency(PYPI, normalize_pypi(n), _line_of(source, n)) for n in unique]


def _strings(value: object) -> list[str]:
    return [item for item in value if isinstance(item, str)] if isinstance(value, list) else []


def _from_package_json(source: SourceFile) -> list[Dependency]:
    try:
        data = json.loads(source.text)
    except ValueError:
        return []
    if not isinstance(data, dict):
        return []
    found: dict[str, None] = {}
    for table in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
        section = data.get(table)
        if not isinstance(section, dict):
            continue
        for name, spec in section.items():
            spec = spec if isinstance(spec, str) else ""
            if spec.startswith("npm:"):  # alias: "my-lodash": "npm:lodash@4"
                target = spec[4:]
                name = target[: target.rfind("@")] if target.rfind("@") > 0 else target
            elif spec.startswith(NPM_NON_REGISTRY) or "/" in spec and not spec.startswith("@"):
                continue
            if NPM_NAME.match(name):
                found[name] = None
    return [Dependency(NPM, name, _line_of(source, name)) for name in found]


# --- typo check -------------------------------------------------------------------------------


def one_edit_apart(a: str, b: str) -> bool:
    """True if `a` becomes `b` with one insertion, deletion, substitution or swap of two
    neighbouring characters."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        diff = [i for i, (x, y) in enumerate(zip(a, b, strict=True)) if x != y]
        if len(diff) == 1:
            return True
        return (
            len(diff) == 2
            and diff[1] == diff[0] + 1
            and a[diff[0]] == b[diff[1]]
            and (a[diff[1]] == b[diff[0]])
        )
    short, long = sorted((a, b), key=len)
    i = 0
    while i < len(short) and short[i] == long[i]:
        i += 1
    return short[i:] == long[i + 1 :]


def similar_popular(ecosystem: str, name: str) -> str | None:
    """The popular package `name` looks like a typo of, if any."""
    popular = POPULAR[ecosystem]
    if name in popular:
        return None
    squashed = re.sub(r"[-_.]", "", name)
    for candidate in sorted(popular):
        if len(candidate) < 5:
            continue
        if one_edit_apart(name, candidate) or (
            squashed == re.sub(r"[-_.]", "", candidate) and name != candidate
        ):
            return candidate
    return None


# --- detector ---------------------------------------------------------------------------------


class PackagesDetector(Detector):
    name = DETECTOR_NAME

    def __init__(
        self,
        registry: Registry | None = None,
        cache: PackageCache | None = None,
        clock=time.time,
        timeout: float = NETWORK_TIMEOUT,
        network: NetworkMemory | None = None,
    ) -> None:
        self.registry = registry
        self.cache = cache
        self.clock = clock
        self.timeout = timeout
        self.network = network

    def handles(self, path: Path) -> bool:
        name = path.name.casefold()
        return name in {"package.json", "pyproject.toml"} or is_requirements_file(path)

    def scan(self, source: SourceFile) -> list[Finding]:
        return self.check(dependencies(source), source.path)

    # Correccion - Poll: se puede revisar una lista de paquetes, sin un archivo de por medio
    def check(self, deps: list[Dependency], path: Path) -> list[Finding]:
        """The findings for `deps`, written in the file at `path`."""
        if not deps:
            return []
        registry = self.registry or default_registry()
        cache = self.cache or PackageCache.default()
        now = self.clock()

        infos: dict[tuple[str, str], PackageInfo | None] = {}
        to_ask = []
        for dep in deps:
            key = (dep.ecosystem, dep.name)
            if key in infos or dep.name in POPULAR[dep.ecosystem]:
                continue
            infos[key] = cache.get(dep.ecosystem, dep.name, now)
            if infos[key] is None and len(to_ask) < MAX_LOOKUPS:
                to_ask.append(key)

        network = self.network or NetworkMemory.default()
        if to_ask and network.is_offline(now):
            to_ask = []  # the registries could not be reached a moment ago: do not wait again
        answers = self._ask(registry, to_ask)
        for key, info in answers.items():
            infos[key] = info
            if info is not None:
                cache.put(*key, info, now)
        cache.save()
        if to_ask and all(answers.get(key) is None for key in to_ask):
            network.remember_offline(now)  # nothing came back: spare the next checks the wait

        findings = []
        for dep in deps:
            info = infos.get((dep.ecosystem, dep.name))
            finding = self._judge(dep, info, now, path)
            if finding is not None:
                findings.append(finding)
        return findings

    def _ask(self, registry: Registry, keys: list[tuple[str, str]]) -> dict:
        """Look the packages up in parallel; give up on whatever is not back in time."""
        answers: dict[tuple[str, str], PackageInfo | None] = {}

        def worker(key: tuple[str, str]) -> None:
            try:
                answers[key] = registry.lookup(*key)
            except Exception:
                answers[key] = None

        threads = [
            threading.Thread(target=worker, args=(key,), daemon=True, name="ztg-registry")
            for key in keys
        ]
        for thread in threads:
            thread.start()
        deadline = time.monotonic() + self.timeout + 0.5
        for thread in threads:
            thread.join(max(0.0, deadline - time.monotonic()))
        return dict(answers)

    @staticmethod
    def _judge(dep: Dependency, info: PackageInfo | None, now: float, path: Path):
        label = f"{dep.ecosystem} package {dep.name}"
        if dep.name in POPULAR[dep.ecosystem] or info is None:
            return None  # well known, or the registry could not be asked
        if not info.exists:
            return MISSING_RULE.finding(path, dep.line, f"{MISSING_RULE.title}: {label}")
        age = now - info.first_release if info.first_release is not None else None
        if age is not None and (
            age < NEW_PACKAGE_AGE or (info.releases <= 1 and age < SINGLE_RELEASE_AGE)
        ):
            return NEW_RULE.finding(path, dep.line, f"{NEW_RULE.title}: {label}")
        established = (
            age is not None and age >= ESTABLISHED_AGE and info.releases >= ESTABLISHED_RELEASES
        )
        popular = similar_popular(dep.ecosystem, dep.name)
        if popular and not established:
            return TYPO_RULE.finding(
                path,
                dep.line,
                f"{TYPO_RULE.title}: {label} (popular: {popular})",
                fix_hint=f"did you mean {popular}? check the spelling before installing it",
            )
        return None


_default_registry: Registry | None = None


def default_registry() -> Registry:
    """The registry used when none is given (tests replace it)."""
    global _default_registry
    if _default_registry is None:
        _default_registry = HttpRegistry()
    return _default_registry
