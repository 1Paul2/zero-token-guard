"""Reads the packages that a project declares: `requirements*.txt`, `pyproject.toml` and
`package.json`, and since #172 also `Pipfile`, `setup.py`, `setup.cfg`, scripts with inline
dependencies (`# /// script`), `Cargo.toml`, `go.mod`, `Gemfile` and `composer.json`, and
since #175 the packages that the MCP server lists start with `npx -y` and `uvx`.

The files of #172 are read by `declared`, which keeps the version that each one asks for, so
that `osv.py` can check the exact ones. Packages from a private source (a Git repository, a
folder, another registry) are left out: their names must not leave the machine, and the public
registry would not know them."""

from __future__ import annotations

import ast
import configparser
import json
import os
import re
import shlex
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from zero_token_guard.detectors.base import SourceFile

if TYPE_CHECKING:
    from zero_token_guard.installs import Wanted

PYPI = "pypi"
NPM = "npm"
CARGO = "cargo"
GO = "go"
RUBYGEMS = "rubygems"
PACKAGIST = "packagist"


@dataclass(frozen=True)
class Dependency:
    ecosystem: str
    name: str
    line: int


@dataclass(frozen=True)
class Declared:
    """A package of a file of #172, with the version it asks for (`==1.0`, `^1.2`, `*`...)."""

    ecosystem: str
    name: str
    spec: str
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


#: Files read by `declared` (#172), by lower-case name.
DECLARING_FILES = frozenset(
    {"pipfile", "setup.py", "setup.cfg", "cargo.toml", "go.mod", "gemfile", "composer.json"}
)
#: The start of the inline metadata of a script (PEP 723).
INLINE_SCRIPT = "# /// script"


# Correccion - Poll: also the install commands of Jupyter notebooks (#156)
def is_mcp_config(path: Path) -> bool:
    """A list of MCP servers (`.mcp.json`, `.cursor/mcp.json`...)."""
    from zero_token_guard.detectors.agent_config import kind_of

    return kind_of(path) == "mcp"


# Correccion - Poll: also the MCP server lists (#175)
def reads_dependencies(path: Path) -> bool:
    """True for every file whose packages `dependencies` can read."""
    name = path.name.casefold()
    return (
        name in {"package.json", "pyproject.toml"}
        or name in DECLARING_FILES
        or is_requirements_file(path)
        or path.suffix.casefold() in {".py", ".pyw", ".ipynb"}
        or is_mcp_config(path)
    )


# Correccion - Poll: also reads the files of #172 through `declared`
# Correccion - Poll: also the install commands of Jupyter notebooks (#156)
# Correccion - Poll: also the packages started by MCP server lists (#175)
def dependencies(source: SourceFile) -> list[Dependency]:
    name = source.path.name.casefold()
    if source.path.suffix.casefold() == ".ipynb":
        unique = {(w.ecosystem, w.name): line for w, line in reversed(notebook_installs(source))}
        return [Dependency(e, n, line) for (e, n), line in reversed(unique.items())]
    if is_mcp_config(source.path):
        started = {(w.ecosystem, w.name): line for w, line in reversed(mcp_installs(source))}
        return [Dependency(e, n, line) for (e, n), line in reversed(started.items())]
    if name == "package.json":
        return _from_package_json(source)
    if name == "pyproject.toml":
        return _from_pyproject(source)
    if is_requirements_file(source.path):
        return _from_requirements(source)
    unique = {(d.ecosystem, d.name): d for d in reversed(declared(source))}
    return [Dependency(d.ecosystem, d.name, d.line) for d in reversed(unique.values())]


def notebook_installs(source: SourceFile) -> list[tuple[Wanted, int]]:
    """The packages that the `!pip install` lines of a notebook install, with their line."""
    from zero_token_guard.detectors.notebooks import install_commands
    from zero_token_guard.installs import packages_to_install

    return [
        (wanted, line)
        for command, line in install_commands(source.text)
        for wanted in packages_to_install(command, source.path.parent)
    ]


def mcp_installs(source: SourceFile) -> list[tuple[Wanted, int]]:
    """The packages that the servers of an MCP list download and start (`npx -y`, `uvx`...),
    with their line. They are read like a command of the terminal, with the `env` of the
    server, so the names that come from a private registry are left out."""
    from zero_token_guard.detectors.agent_config import load_jsonc, mcp_servers
    from zero_token_guard.installs import packages_to_install

    folder = source.path.parent
    if folder.name.startswith("."):
        folder = folder.parent  # .cursor and .vscode: the servers start in the project
    found = []
    for server in mcp_servers(load_jsonc(source.text)):
        command = shlex.join((server.command, *server.args))
        env = {**os.environ, **dict(server.env)}
        for wanted in packages_to_install(command, folder, env):
            line = line_of(source, wanted.name)
            found.append((wanted, line if line > 1 else line_of(source, server.name)))
    return found


def declared(source: SourceFile) -> list[Declared]:
    """The packages of a file of #172 that come from the public registry."""
    name = source.path.name.casefold()
    readers = {
        "pipfile": _from_pipfile,
        "setup.py": _from_setup_py,
        "setup.cfg": _from_setup_cfg,
        "cargo.toml": _from_cargo_toml,
        "go.mod": _from_go_mod,
        "gemfile": _from_gemfile,
        "composer.json": _from_composer_json,
    }
    reader = readers.get(name)
    if reader is None and source.path.suffix.casefold() in {".py", ".pyw"}:
        reader = _from_inline_script
    if reader is None:
        return []
    try:
        return reader(source)
    except (
        ValueError,
        TypeError,
        AttributeError,
        KeyError,
        SyntaxError,
        RecursionError,
        configparser.Error,
    ):
        return []  # a broken file: nothing to say about it


def _pep508(source: SourceFile, specs: list[str]) -> list[Declared]:
    """PyPI packages from requirement strings such as `flask[async]>=2.0 ; python_version>'3'`."""
    found = []
    for spec in specs:
        text = spec.split(";", 1)[0].strip()
        if not text or text.startswith(("-", "#")) or "://" in text or " @ " in text:
            continue
        match = PEP508_NAME.match(text)
        if match:
            rest = re.sub(r"^\s*\[[^\]]*\]", "", text[match.end() :]).strip()
            name = match.group(1)
            found.append(Declared(PYPI, normalize_pypi(name), rest, line_of(source, name)))
    return found


def _from_pipfile(source: SourceFile) -> list[Declared]:
    data = tomllib.loads(source.text)
    if any(
        isinstance(s, dict) and "pypi.org" not in str(s.get("url", ""))
        for s in data.get("source") or []
    ):
        return []  # a private index: its names must not reach PyPI
    found = []
    for table in ("packages", "dev-packages"):
        for name, spec in (data.get(table) or {}).items():
            if isinstance(spec, dict):
                if {"git", "path", "file", "editable", "index"} & spec.keys():
                    continue
                spec = spec.get("version", "*")
            if isinstance(spec, str):
                found.append(Declared(PYPI, normalize_pypi(name), spec, line_of(source, name)))
    return found


SETUP_KEYWORDS = ("install_requires", "setup_requires", "tests_require", "extras_require")


def _from_setup_py(source: SourceFile) -> list[Declared]:
    """The requirement lists written as literals in the call to `setup(...)`."""
    specs: list[str] = []
    for node in ast.walk(ast.parse(source.text)):
        if not isinstance(node, ast.Call):
            continue
        for keyword in node.keywords:
            if keyword.arg not in SETUP_KEYWORDS:
                continue
            values = [keyword.value]
            if isinstance(keyword.value, ast.Dict):
                values = list(keyword.value.values)
            for value in values:
                if isinstance(value, (ast.List, ast.Tuple)):
                    specs += [
                        e.value
                        for e in value.elts
                        if isinstance(e, ast.Constant) and isinstance(e.value, str)
                    ]
    return _pep508(source, specs)


def _from_setup_cfg(source: SourceFile) -> list[Declared]:
    parser = configparser.ConfigParser(interpolation=None)
    parser.read_string(source.text)
    specs: list[str] = []
    if parser.has_section("options"):
        for key in ("install_requires", "setup_requires", "tests_require"):
            specs += parser.get("options", key, fallback="").splitlines()
    if parser.has_section("options.extras_require"):
        for _, value in parser.items("options.extras_require"):
            specs += value.splitlines()
    return _pep508(source, specs)


def _from_inline_script(source: SourceFile) -> list[Declared]:
    """The `dependencies` of the `# /// script` block of a Python script (PEP 723)."""
    if INLINE_SCRIPT not in source.text:
        return []
    lines = source.text.splitlines()
    start = next(i for i, line in enumerate(lines) if line.rstrip() == INLINE_SCRIPT)
    block = []
    for line in lines[start + 1 :]:
        if line.rstrip() == "# ///":
            break
        if not line.startswith("#"):
            return []  # the block never ends: not metadata
        block.append(line[2:] if line.startswith("# ") else line[1:])
    else:
        return []
    data = tomllib.loads("\n".join(block))
    return _pep508(source, _strings(data.get("dependencies")))


def _from_cargo_toml(source: SourceFile) -> list[Declared]:
    data = tomllib.loads(source.text)
    tables = [data.get(t) for t in ("dependencies", "dev-dependencies", "build-dependencies")]
    tables += [
        target.get(t)
        for target in (data.get("target") or {}).values()
        if isinstance(target, dict)
        for t in ("dependencies", "dev-dependencies", "build-dependencies")
    ]
    found = []
    for table in tables:
        for name, spec in (table or {}).items():
            if isinstance(spec, dict):
                if {"git", "path", "registry", "workspace"} & spec.keys():
                    continue
                name = spec.get("package", name)
                spec = spec.get("version", "*")
            if isinstance(spec, str):
                found.append(Declared(CARGO, name, spec, line_of(source, name)))
    return found


GO_REQUIRE = re.compile(r"^\s*(?:require\s+)?([a-z0-9][\w.\-~/]*\.[\w.\-~/]+)\s+(v[\w.\-+]+)")


def _from_go_mod(source: SourceFile) -> list[Declared]:
    found = []
    replaced = set()
    inside = False
    for number, line in enumerate(source.lines, start=1):
        text = line.split("//", 1)[0].strip()
        if text.startswith("replace"):
            target = text.removeprefix("replace").strip().strip("(").split("=>")[0].split()
            replaced.update(target[:1])
            continue
        if text.startswith("require ("):
            inside = True
            continue
        if inside and text == ")":
            inside = False
            continue
        if not (inside or text.startswith("require ")):
            continue
        match = GO_REQUIRE.match(text)
        if match:
            found.append(Declared(GO, match.group(1), match.group(2), number))
    return [d for d in found if d.name not in replaced]


GEM = re.compile(r"""^\s*gem\s*\(?\s*["']([\w.\-]+)["']((?:\s*,\s*["'][^"']*["'])*)(.*)$""")
GEMFILE_SOURCE = re.compile(r"""^\s*source\s*\(?\s*["']([^"']+)["']\s*\)?\s*(do)?""")


def _from_gemfile(source: SourceFile) -> list[Declared]:
    found = []
    private_block = 0
    for number, line in enumerate(source.lines, start=1):
        origin = GEMFILE_SOURCE.match(line)
        if origin:
            public = "rubygems.org" in origin.group(1)
            if origin.group(2):
                private_block += 0 if public else 1
            elif not public:
                return []  # every gem comes from a private server
            continue
        if private_block and re.match(r"^\s*end\b", line):
            private_block -= 1
            continue
        gem = GEM.match(line)
        if not gem or private_block:
            continue
        options = gem.group(3)
        if re.search(r"\b(?:git|github|path|source)\s*:|:(?:git|github|path|source)\s*=>", options):
            continue
        versions = re.findall(r"""["']([^"']*)["']""", gem.group(2))
        found.append(Declared(RUBYGEMS, gem.group(1), ", ".join(versions) or "*", number))
    return found


def _from_composer_json(source: SourceFile) -> list[Declared]:
    data = json.loads(source.text)
    if not isinstance(data, dict) or data.get("repositories"):
        return []  # packages may come from a private repository
    found = []
    for table in ("require", "require-dev"):
        for name, spec in (data.get(table) or {}).items():
            if "/" not in name or not isinstance(spec, str):
                continue  # php, ext-json and lib-icu are not packages
            found.append(Declared(PACKAGIST, name.lower(), spec, line_of(source, name)))
    return found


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


# Correccion - Poll: also reads [tool.uv] dev-dependencies (#172)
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
    tool = data.get("tool")
    uv = tool.get("uv") if isinstance(tool, dict) else None
    if isinstance(uv, dict):
        specs += _strings(uv.get("dev-dependencies"))  # #172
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
