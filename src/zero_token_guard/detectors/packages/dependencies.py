"""Reads the packages that a project declares: `requirements*.txt`, `pyproject.toml` and
`package.json`."""

from __future__ import annotations

import json
import re
import tomllib
from dataclasses import dataclass
from pathlib import Path

from zero_token_guard.detectors.base import SourceFile

PYPI = "pypi"
NPM = "npm"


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


def line_of(source: SourceFile, name: str) -> int:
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
    return [Dependency(PYPI, normalize_pypi(n), line_of(source, n)) for n in unique]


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
    return [Dependency(NPM, name, line_of(source, name)) for name in found]
