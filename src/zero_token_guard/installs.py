"""Find the packages a shell command is about to install (issue #116).

Agents usually add a package with `npm install <name>`, not by editing `package.json`. The
install scripts of a malicious package run at that moment, so a check after the command is too
late. Claude Code runs the hook before the command (`PreToolUse`), this module reads the
packages in it, and the checks of ZTG-PKG-001 to ZTG-PKG-004 decide.

Read: pip, uv, uvx, poetry, pipx, npm, npx, pnpm, yarn, bun and bunx, with `create`/`init`.

When in doubt a package is left out, never reported: an option this module does not know may
take the next word as its value, so that word is skipped. Left out on purpose:
- local paths, archives, URLs and git repositories (`./lib`, `-e .`, `git+https://...`);
- `-r requirements.txt`: that file was checked when it was edited;
- packages of the project's own workspace;
- everything that may come from a private registry, set in the command, in an environment
  variable or in a file such as `.npmrc`. Those names are never sent anywhere.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import time
import tomllib
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from itertools import islice
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from zero_token_guard.config import Config
    from zero_token_guard.findings import Finding

PYPI = "pypi"
NPM = "npm"


@dataclass(frozen=True)
class Wanted:
    """One package the command would install. `version` only when it is exact."""

    ecosystem: str
    name: str
    version: str | None = None


# --- reading the command ----------------------------------------------------------------------

HEREDOC = re.compile(r"<<-?\s*(['\"]?)(\w+)\1([^\n]*)\n.*?^[ \t]*\2[ \t]*$", re.S | re.M)
#: PowerShell text on several lines: @'...'@ and @"..."@.
HERE_STRING = re.compile(r"@(['\"])\r?\n.*?^\1@", re.S | re.M)
CONTINUED_LINE = re.compile(r"\\\r?\n")
COMMENT = re.compile(r"(?:^|(?<=\s))#[^\n]*")
ASSIGNMENT = re.compile(r"^(?:\$env:)?([A-Za-z_]\w*)=", re.I)

#: Words that may come before the program: `sudo pip install x`, `if npm i x; then`.
PREFIXES = frozenset(
    {
        "sudo", "env", "time", "timeout", "nohup", "nice", "command", "exec", "builtin",
        "if", "then", "else", "elif", "do", "while", "until", "!", "{",
    }
)  # fmt: skip
#: Programs that run another one inside an environment: `uv run pip install x`.
RUNNERS = frozenset({"uv", "poetry", "pdm", "pipenv"})


def split_commands(command: str, powershell: bool = False) -> list[list[str]]:
    """The simple commands in `command`, as words: `cd x && npm i y` gives two. Text inside
    quotes and here-documents is never read as a command. Raises ValueError when the quotes
    do not close."""
    if powershell:  # a backslash is part of a path there
        text = HERE_STRING.sub("''", command).replace("`\r\n", " ").replace("`\n", " ")
        text = text.replace("\\", "/")
    else:
        text = CONTINUED_LINE.sub(" ", HEREDOC.sub(r"\3", command))
    try:
        return _split(text)
    except ValueError:
        return _split(COMMENT.sub("", text))  # an apostrophe in a comment, maybe


def _split(text: str) -> list[list[str]]:
    lexer = shlex.shlex(text, posix=True, punctuation_chars=";&|()<>\n")
    lexer.whitespace = " \t\r"
    lexer.whitespace_split = True
    lexer.commenters = ""
    commands: list[list[str]] = [[]]
    redirect = comment = False
    for word in lexer:
        if word and not word.strip(";&|()<>\n"):
            comment = comment and "\n" not in word
            redirect = "<" in word or ">" in word
            if not redirect:
                commands.append([])
            elif commands[-1] and commands[-1][-1].isdigit():
                commands[-1].pop()  # the 2 of `2>&1`
        elif comment:
            continue
        elif redirect:
            redirect = False  # the file of `> out.txt`
        elif word.startswith("#"):
            comment = True
        else:
            commands[-1].append(word)
    return [words for words in commands if words]


def _program(word: str) -> str:
    """`/usr/bin/pip3.12` and `.venv\\Scripts\\pip.exe` are `pip`."""
    name = word.replace("\\", "/").rsplit("/", 1)[-1].casefold()
    name = re.sub(r"\.(?:exe|cmd|ps1|bat)$", "", name)
    match = re.match(r"(pip|python|py)[\d.]*$", name)
    return match.group(1) if match else name


# --- options ----------------------------------------------------------------------------------

#: Options without a value. An option that is not here may have one.
COMMON_SWITCHES = frozenset(
    """
    -q -v -vv -y -D --quiet --verbose --silent --force --yes --dev --dry-run --offline
    --prefer-offline --frozen --json
    """.split()
)
PYTHON_SWITCHES = COMMON_SWITCHES | frozenset(
    """
    -U -I -qq --upgrade --user --pre --force-reinstall --ignore-installed --prefer-binary
    --break-system-packages --require-virtualenv --disable-pip-version-check --use-pep517
    --system --strict --exact --reinstall --locked --active --isolated --raw --refresh
    --native-tls --include-deps --lock --allow-prereleases
    """.split()
)
NODE_SWITCHES = COMMON_SWITCHES | frozenset(
    """
    -s -d -S -P -O -E -B -g -f -W -ws --global --save --save-dev --save-exact --save-optional
    --save-peer --save-prod --save-bundle --exact --optional --peer --prod --production --tilde
    --legacy-peer-deps --strict-peer-deps --ignore-scripts --package-lock-only --lockfile-only
    --ignore-workspace-root-check --workspace-root --workspaces --include-workspace-root
    --recursive --progress --bun --long --latest --trust --use-npm --use-pnpm --use-yarn
    --use-bun
    """.split()
)
#: These take a value in npm and not in pnpm.
PNPM_SWITCHES = NODE_SWITCHES | {"-w", "-r"}
SWITCHES = dict.fromkeys(("pip", "uv", "poetry", "pipx"), PYTHON_SWITCHES) | {"pnpm": PNPM_SWITCHES}

#: The packages come from somewhere else than PyPI or npm, or may do so.
REGISTRY_OPTIONS = frozenset(
    {
        "-i", "--index-url", "--extra-index-url", "--index", "--default-index", "--no-index",
        "--find-links", "--registry", "--source", "--userconfig", "--config-file", "--pip-args",
    }
)  # fmt: skip
#: The folder the tool works in.
FOLDER_OPTIONS = frozenset({"--prefix", "-C", "--dir", "--cwd", "--directory", "--project"})


@dataclass
class _Words:
    """The words after the program: the plain ones, and the options with their values."""

    plain: list[str]
    options: list[tuple[str, str | None]]

    def values(self, *names: str) -> list[str]:
        return [value for name, value in self.options if name in names and value]


def _parse(tool: str, words: list[str], stop_after: int | None = None) -> _Words:
    """`stop_after`: how many plain words belong to the tool. The ones after the program of
    `npx create-x my-app` are for that program."""
    found = _Words([], [])
    switches = SWITCHES.get(tool, NODE_SWITCHES)
    position = 0
    while position < len(words):
        word = words[position]
        position += 1
        if word == "--":
            found.plain += words[position:]
            break
        if word.startswith("-") and len(word) > 1:
            name, equals, value = word.partition("=")
            has_value = not equals and name not in switches and not name.startswith("--no-")
            if equals:
                found.options.append((name, value or None))
            elif has_value and position < len(words) and not words[position].startswith("-"):
                found.options.append((name, words[position]))
                position += 1
            else:
                found.options.append((name, None))
            continue
        found.plain.append(word)
        if stop_after is not None and len(found.plain) >= stop_after:
            break
    return found


# --- package names ----------------------------------------------------------------------------

PYTHON_SPEC = re.compile(
    r"^(?P<name>[A-Za-z0-9](?:[A-Za-z0-9._\-]*[A-Za-z0-9])?)\s*(?:\[[^\]]*\])?\s*"
    r"(?P<spec>(?:[<>=!~@^].*)?)$",
    re.S,
)
PYTHON_EXACT = re.compile(r"^(?:===?|@)\s*v?(\d+(?:\.\d+)+[A-Za-z0-9.+!\-]*)\s*(?:;.*)?$", re.S)
NPM_NAME = re.compile(r"^(?:@[a-z0-9][\w.\-]*/)?[a-z0-9][\w.\-]*$")
NPM_EXACT = re.compile(r"^[=v]?(\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.\-+]*)?)$")
ARCHIVES = (".whl", ".tar.gz", ".tgz", ".zip", ".tar.bz2", ".tar", ".txt", ".toml")


def python_package(text: str) -> Wanted | None:
    """`flask[async]==3.0.0`, `ruff@0.5.0` or `httpx`. None for a path, a URL or a file."""
    text = text.strip()
    if any(mark in text for mark in ("/", "\\", "$", "*")) or text.casefold().endswith(ARCHIVES):
        return None
    match = PYTHON_SPEC.match(text)
    if match is None:
        return None
    name = re.sub(r"[-_.]+", "-", match.group("name")).lower()  # PEP 503
    exact = PYTHON_EXACT.match(match.group("spec").strip())
    return Wanted(PYPI, name, exact.group(1) if exact else None)


def npm_package(text: str) -> Wanted | None:
    """`express`, `@types/node@20.1.0` or `alias@npm:lodash@4`. None for anything that does not
    come from the registry: `./lib`, `user/repo`, `file:`, `https:`."""
    text = text.strip()
    name, spec = _npm_parts(text)
    if spec.startswith("npm:"):
        name, spec = _npm_parts(spec[4:])
    if ":" in spec or "/" in spec or not NPM_NAME.match(name):
        return None
    if not name.startswith("@") and name.endswith(ARCHIVES):
        return None
    exact = NPM_EXACT.match(spec)
    return Wanted(NPM, name, exact.group(1) if exact else None)


def _npm_parts(text: str) -> tuple[str, str]:
    at = text.find("@", 1)
    return (text[:at], text[at + 1 :]) if at > 0 else (text, "")


def create_package(text: str) -> Wanted | None:
    """`npm create vite@latest` runs the package `create-vite`."""
    name, spec = _npm_parts(text)
    if name.startswith("@"):
        scope, _, rest = name.partition("/")
        name = f"{scope}/create-{rest}" if rest else f"{scope}/create"
    elif "/" in name or name.startswith("."):
        return None
    else:
        name = f"create-{name}"
    return npm_package(f"{name}@{spec}" if spec else name)


# --- one simple command -----------------------------------------------------------------------


@dataclass(frozen=True)
class _Install:
    """What one simple command installs, before looking at the configured registries."""

    ecosystem: str
    specs: tuple[str, ...]
    options: tuple[tuple[str, str | None], ...] = ()
    #: `npx` and similar: a program of the project is used instead when it is installed.
    runs: bool = False
    creates: bool = False


def _read(words: list[str]) -> _Install | None:
    program, rest = _program(words[0]), words[1:]
    if program in ("python", "py"):
        rest = rest[1:] if rest[:1] and re.match(r"^-\d", rest[0]) else rest
        if rest[:2] != ["-m", "pip"]:
            return None
        program, rest = "pip", rest[2:]
    if program in RUNNERS and rest[:1] == ["run"] and len(rest) > 1:
        inner = _read(rest[1:]) if not rest[1].startswith("-") else None
        if inner is not None:
            return inner
    if program == "pip":
        return _python("pip", rest, ("install",))
    if program == "uv":
        return _uv(rest)
    if program == "uvx":
        return _uvx(rest)
    if program == "poetry":
        return _python("poetry", rest, ("add",))
    if program == "pipx":
        return _pipx(rest)
    if program in ("npm", "pnpm", "yarn", "bun"):
        return _node(program, rest)
    if program in ("npx", "bunx", "pnpx"):
        return _npx(rest)
    return None


def _python(tool: str, rest: list[str], verb: tuple[str, ...]) -> _Install | None:
    words = _parse(tool, rest)
    if tuple(words.plain[: len(verb)]) != verb:
        return None
    return _Install(PYPI, tuple(words.plain[len(verb) :]), tuple(words.options))


def _uv(rest: list[str]) -> _Install | None:
    plain = _parse("uv", rest).plain
    if plain[:2] == ["tool", "run"]:
        return _uvx(rest[rest.index("run") + 1 :])
    if plain[:1] == ["run"]:
        words = _parse("uv", rest, stop_after=2)
        return _Install(PYPI, _commas(words.values("--with")), tuple(words.options))
    for verb in (("add",), ("pip", "install"), ("tool", "install")):
        found = _python("uv", rest, verb)
        if found is not None:
            return found
    return None


def _uvx(rest: list[str]) -> _Install:
    words = _parse("uv", rest, stop_after=1)
    source = words.values("--from") or words.plain[:1]
    return _Install(PYPI, (*source, *_commas(words.values("--with", "-w"))), tuple(words.options))


def _pipx(rest: list[str]) -> _Install | None:
    words = _parse("pipx", rest, stop_after=2)
    if words.plain[:1] == ["run"]:
        specs = words.values("--spec") or words.plain[1:]
        return _Install(PYPI, tuple(specs), tuple(words.options))
    return _python("pipx", rest, ("install",))


def _commas(values: Iterable[str]) -> tuple[str, ...]:
    return tuple(part for value in values for part in value.split(","))


def _node(tool: str, rest: list[str]) -> _Install | None:
    words = _parse(tool, rest)
    plain = words.plain
    if plain[:1] == ["global"]:  # yarn global add
        plain = plain[1:]
    elif plain[:1] == ["workspace"]:  # yarn workspace <name> add
        plain = plain[2:]
    if not plain:
        return None
    verb = plain[0]
    if verb in ("add", "install", "i", "isntall", "in"):
        if verb != "add" and tool == "yarn":
            return None  # `yarn install` takes no packages
        return _Install(NPM, tuple(plain[1:]), tuple(words.options))
    after = rest[rest.index(verb) + 1 :]
    if verb in ("create", "init") and len(plain) > 1:
        if verb == "init" and tool != "npm":
            return None
        created = _parse(tool, after, stop_after=1)
        options = (*words.options, *created.options)
        return _Install(NPM, tuple(created.plain[:1]), options, creates=True)
    runners = {"npm": ("exec", "x"), "pnpm": ("dlx",), "yarn": ("dlx",), "bun": ("x",)}
    if verb in runners[tool]:
        return _npx(after)
    return None


def _npx(rest: list[str]) -> _Install | None:
    if "--no-install" in rest or "--no" in rest:
        return None
    words = _parse("npm", rest, stop_after=1)
    packages = words.values("-p", "--package")
    return _Install(NPM, tuple(packages or words.plain[:1]), tuple(words.options), not packages)


# --- the whole command ------------------------------------------------------------------------


def packages_to_install(
    command: object,
    folder: Path,
    env: Mapping[str, str] | None = None,
    powershell: bool = False,
) -> list[Wanted]:
    """The public packages `command` would install when it runs in `folder`. Empty when it
    installs none, or when the command cannot be read."""
    env = os.environ if env is None else env
    if not isinstance(command, str) or not command.strip():
        return []
    try:
        commands = split_commands(command, powershell)
    except ValueError:
        return []
    found: dict[Wanted, None] = {}
    settings = dict(env)
    for words in commands:
        words, assigned = _without_prefixes(words)
        if not words:
            settings |= assigned  # `export`-like: `$env:PIP_INDEX_URL = ...; pip install x`
            continue
        if words[0] == "export":
            settings |= _assignments(words[1:])
            continue
        if _program(words[0]) in ("cd", "pushd", "set-location") and len(words) > 1:
            if words[-1] == "-" or "$" in words[-1]:
                break  # an unknown folder may have its own private registry
            folder = folder / _with_home(words[-1], env)
            continue
        install = _read(words)
        if install is None:
            continue
        for wanted in _public(install, folder, settings | assigned):
            found[wanted] = None
    return list(found)


def _with_home(path: str, env: Mapping[str, str]) -> str:
    home = _home(env)
    return str(home) + path[1:] if home and re.match(r"^~(?:/|$)", path) else path


def _assignments(words: list[str]) -> dict[str, str]:
    return {
        match.group(1): word.partition("=")[2]
        for word in words
        if (match := ASSIGNMENT.match(word))
    }


def _without_prefixes(words: list[str]) -> tuple[list[str], dict[str, str]]:
    """The command without `FOO=1`, `sudo -E` and similar, and the variables it sets."""
    assigned: dict[str, str] = {}
    prefixed = False
    for position, word in enumerate(words):
        if word.casefold().startswith("$env:"):  # PowerShell: `$env:NAME = 'value'`
            return [], {word[5:].partition("=")[0]: "set"}
        if ASSIGNMENT.match(word):
            assigned |= _assignments([word])
        elif word in PREFIXES:
            prefixed = True
        elif not (prefixed and (word.startswith("-") or re.match(r"^\d+[smhd]?$", word))):
            return words[position:], assigned
    return [], assigned


def _public(install: _Install, folder: Path, env: Mapping[str, str]) -> list[Wanted]:
    """The packages of `install` that come from the public registry."""
    if any(name in REGISTRY_OPTIONS for name, _ in install.options):
        return []
    for name, value in install.options:
        if name in FOLDER_OPTIONS and value:
            folder = folder / value
    read = python_package if install.ecosystem == PYPI else npm_package
    if install.creates:
        read = create_package
    wanted = [package for spec in install.specs if (package := read(spec)) is not None]
    if not wanted:
        return []
    private = private_npm if install.ecosystem == NPM else private_python
    scopes = private(folder, env)
    if scopes is None:
        return []
    own = workspace_names(folder, install.ecosystem)
    return [
        package
        for package in wanted
        if package.name not in own
        and package.name.partition("/")[0] not in scopes
        and not (install.runs and _is_installed_program(package.name, folder))
    ]


def _is_installed_program(name: str, folder: Path) -> bool:
    """`npx tsc` runs the `tsc` of the project when there is one: nothing is installed."""
    names = (name, f"{name}.cmd", name.partition("/")[2] or name)
    return any(
        (parent / "node_modules" / ".bin" / candidate).exists()
        for parent in (folder, *folder.parents)
        for candidate in names
    )


# --- private registries -----------------------------------------------------------------------

PUBLIC_HOSTS = re.compile(
    r"^['\"]?https?://(?:registry\.npmjs\.org|registry\.yarnpkg\.com|pypi\.org|"
    r"files\.pythonhosted\.org)(?:[/'\"]|$)"
)
NPM_VARIABLE = re.compile(
    r"^(?:npm_config_(?:.*_)?registry|npm_config_userconfig|yarn_(?:npm_)?registry(?:_server)?|"
    r"bun_config_registry)$",
    re.I,
)
PYTHON_VARIABLE = re.compile(r"^(?:PIP|UV)_(?:\w*INDEX\w*|FIND_LINKS|CONFIG_FILE)$", re.I)
#: `registry=https://...` in .npmrc, `registry "https://..."` in .yarnrc, `npmRegistryServer:`
#: in .yarnrc.yml and `registry = "..."` in bunfig.toml; with `@scope:` for one scope.
NPM_SETTING = re.compile(
    r"^\s*\"?(?:(?P<scope>@[\w.\-]+):)?(?:registry|npmRegistryServer)\"?\s*[=:\s]\s*(?P<url>\S+)",
    re.M | re.I,
)
PYTHON_SETTING = re.compile(
    r"^\s*(?:index-url|extra-index-url|find-links|no-index|default-index)\s*=\s*"
    r"(?P<urls>\S+(?:\n[ \t]+\S+)*)",
    re.M | re.I,
)
PYTHON_INDEX_TABLE = re.compile(r"^\s*\[\[\s*(?:tool\.uv\.)?index\s*\]\]|"
                                r"^\s*\[\[\s*tool\.poetry\.source\s*\]\]", re.M)  # fmt: skip
#: Settings files larger than this are not read.
MAX_SETTINGS_BYTES = 200_000


def private_npm(folder: Path, env: Mapping[str, str]) -> set[str] | None:
    """The scopes with their own registry. None when every package may come from one."""
    if _variable_is_private(env, NPM_VARIABLE):
        return None
    names = (".npmrc", ".yarnrc", ".yarnrc.yml", "bunfig.toml", ".bunfig.toml")
    scopes: set[str] = set()
    for text in _settings(folder, names, _home(env)):
        if "npmScopes" in text or "install.scopes" in text:
            return None  # scopes written in a way this module does not read
        for match in NPM_SETTING.finditer(text):
            if PUBLIC_HOSTS.match(match.group("url")):
                continue
            if not match.group("scope"):
                return None
            scopes.add(match.group("scope"))
    return scopes


# Correccion - Poll: an index table that only points to PyPI is not a private index (#156)
def private_python(folder: Path, env: Mapping[str, str]) -> set[str] | None:
    """An empty set, or None when packages may come from a private index."""
    if _variable_is_private(env, PYTHON_VARIABLE):
        return None
    home = _home(env)
    extra = [Path("/etc/pip.conf"), Path("/etc/uv/uv.toml")]
    if home is not None:
        extra += [home / ".pip" / "pip.conf", home / "pip" / "pip.ini"]
        for base in (home / ".config", home / "Library" / "Application Support"):
            extra += [base / "pip" / "pip.conf", base / "uv" / "uv.toml"]
    for variable in ("APPDATA", "VIRTUAL_ENV", "XDG_CONFIG_HOME"):
        if env.get(variable):
            base = Path(env[variable])
            extra += [base / "pip" / name for name in ("pip.ini", "pip.conf")]
            extra += [base / "pip.ini", base / "pip.conf", base / "uv" / "uv.toml"]
    texts = _settings(folder, ("pyproject.toml", "uv.toml", "pip.conf", "pip.ini"), None, extra)
    for text in texts:
        if PYTHON_INDEX_TABLE.search(text) and _has_private_index(text):
            return None
        for match in PYTHON_SETTING.finditer(text):
            if not all(PUBLIC_HOSTS.match(url) for url in match.group("urls").split()):
                return None
    return set()


def _has_private_index(text: str) -> bool:
    """True unless every index table of the TOML file (`[[index]]` of uv.toml,
    `[[tool.uv.index]]`, `[[tool.poetry.source]]`) points to PyPI."""
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return True
    tool = data.get("tool", {}) if isinstance(data.get("tool"), dict) else {}
    uv = tool.get("uv", {}) if isinstance(tool.get("uv"), dict) else {}
    poetry = tool.get("poetry", {}) if isinstance(tool.get("poetry"), dict) else {}
    tables = []
    for value in (data.get("index"), uv.get("index"), poetry.get("source")):
        tables += value if isinstance(value, list) else []
    for table in tables:
        url = table.get("url") if isinstance(table, dict) else None
        if not isinstance(url, str) or not PUBLIC_HOSTS.match(url):
            return True
    return False


def _variable_is_private(env: Mapping[str, str], names: re.Pattern[str]) -> bool:
    return any(
        value and names.match(name) and not PUBLIC_HOSTS.match(value) for name, value in env.items()
    )


def _home(env: Mapping[str, str]) -> Path | None:
    home = env.get("USERPROFILE") or env.get("HOME")
    return Path(home) if home else None


def _settings(
    folder: Path, names: tuple[str, ...], home: Path | None, extra: Iterable[Path] = ()
) -> Iterable[str]:
    """The text of the settings files in `folder`, the folders above it and the user's. Only
    the addresses in them are looked at; nothing is kept or shown."""
    folders = [folder, *folder.parents, *([home] if home else [])]
    for path in (*(parent / name for parent in folders for name in names), *extra):
        try:
            if path.is_file() and path.stat().st_size <= MAX_SETTINGS_BYTES:
                yield path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue


# --- the project's own packages ---------------------------------------------------------------

#: At most this many folders of a workspace are read.
MAX_MEMBERS = 300


def workspace_names(folder: Path, ecosystem: str) -> set[str]:
    """The names of the packages in the same workspace (monorepo): they are not downloaded."""
    manifest = "package.json" if ecosystem == NPM else "pyproject.toml"
    names: set[str] = set()
    for root in (folder, *folder.parents):
        for pattern in _members(root, ecosystem):
            try:
                members = list(islice(root.glob(pattern), MAX_MEMBERS))
            except (ValueError, NotImplementedError, OSError):
                continue
            for member in members:
                name = _name_of(member / manifest)
                if name:
                    names.add(name)
    return names


def _members(root: Path, ecosystem: str) -> list[str]:
    if ecosystem == NPM:
        members = _load(root / "package.json").get("workspaces")
        if isinstance(members, dict):  # an old form of yarn
            members = members.get("packages")
        try:
            text = (root / "pnpm-workspace.yaml").read_text(encoding="utf-8")
            listed = re.findall(r"^\s*-\s*['\"]?([^'\"#\s]+)", text, re.M)
        except (OSError, ValueError):
            listed = []
    else:
        listed = []
        table = _load(root / "pyproject.toml")
        for key in ("tool", "uv", "workspace"):
            table = table.get(key) if isinstance(table.get(key), dict) else {}
        members = table.get("members")
    members = members if isinstance(members, list) else []
    patterns = [item for item in (*members, *listed) if isinstance(item, str) and item]
    # One level is enough, and `**` would walk through node_modules.
    return [p.removeprefix("./").replace("**", "*") for p in patterns if not p.startswith("!")]


def _name_of(manifest: Path) -> str | None:
    data = _load(manifest)
    if manifest.name == "pyproject.toml":
        data = data.get("project") if isinstance(data.get("project"), dict) else {}
    name = data.get("name")
    if not isinstance(name, str):
        return None
    return name if manifest.name == "package.json" else re.sub(r"[-_.]+", "-", name).lower()


def _load(path: Path) -> dict:
    try:
        if path.stat().st_size > MAX_SETTINGS_BYTES:
            return {}
        text = path.read_text(encoding="utf-8-sig")
        data = json.loads(text) if path.suffix == ".json" else tomllib.loads(text)
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


# --- the check ---------------------------------------------------------------------------------

#: Shown after the problems. Someone may need a brand new package, or an old version.
ASK_NOTE = (
    "The command did not run. If the user confirms the package, run it again ending with "
    "`# ztg-ignore: {rules}`."
)


def refusal(
    payload: Mapping[str, Any],
    folder: Path,
    env: Mapping[str, str] | None = None,
    config: Config | None = None,
) -> str:
    """Why the command in `payload` must not run: the message for Claude, or an empty string
    when it may. Only a real finding stops a command. Without network, or with a command that
    cannot be read, the answer is always empty."""
    tool_input = payload.get("tool_input")
    command = tool_input.get("command") if isinstance(tool_input, Mapping) else None
    powershell = payload.get("tool_name") == "PowerShell"
    wanted = packages_to_install(command, folder, env, powershell)
    if not wanted or not _is_first(payload, env):
        return ""

    from zero_token_guard.config import load_config
    from zero_token_guard.findings import at_least
    from zero_token_guard.formatter import one_line
    from zero_token_guard.suppress import ignored_ids

    if config is None:
        root = (os.environ if env is None else env).get("CLAUDE_PROJECT_DIR", "").strip()
        config = load_config(Path(root) if root else folder, env)
    ignored = ignored_ids(str(command))
    findings = [
        finding
        for finding in at_least(_findings(wanted, config), config.min_severity)
        if not ignored & {finding.rule_id.casefold(), (finding.cwe or "").casefold()}
    ]
    if not findings:
        return ""
    count = len(findings)
    lines = [f"zero-token-guard found {count} problem{'' if count == 1 else 's'}:"]
    # The message of these rules holds only the package, which is in Claude's own command.
    lines += [
        one_line(f"{f.rule_id} {f.message} ({f.cwe})") + f"  {one_line(f.fix_hint)}"
        for f in findings[:MAX_SHOWN]
    ]
    if count > MAX_SHOWN:
        lines.append(f"+{count - MAX_SHOWN} more")
    rules = ", ".join(sorted({finding.rule_id for finding in findings}))
    return "\n".join([*lines, ASK_NOTE.format(rules=rules)]) + "\n"


MAX_SHOWN = 5


def _findings(wanted: list[Wanted], config: Config) -> list[Finding]:
    from zero_token_guard.detectors.packages.dependencies import Dependency
    from zero_token_guard.detectors.packages.osv import Pin, VulnerabilitiesDetector
    from zero_token_guard.detectors.packages.registry import PackagesDetector

    found: list[Finding] = []
    path = Path("command")
    if "packages" not in config.disabled:
        deps = [Dependency(package.ecosystem, package.name, 1) for package in wanted]
        found += PackagesDetector().check(deps, path)
    if "vulnerabilities" not in config.disabled:
        pins = [Pin(p.ecosystem, p.name, p.version, 1) for p in wanted if p.version]
        found += VulnerabilitiesDetector().check(pins, path)
    return found


#: The marks of commands already checked are deleted after this many seconds.
MAX_CALL_AGE = 3600


def _is_first(payload: Mapping[str, Any], env: Mapping[str, str] | None) -> bool:
    """False when another process is already checking this same command.

    The settings have one entry per tool (`npm`, `pip`...), because the `if` of a hook holds
    one rule. Claude Code starts one process for each entry that matches, at the same time,
    and `pip install x && npm install y` matches two: only the first one answers."""
    from zero_token_guard.session import cache_dir

    call, base = payload.get("tool_use_id"), cache_dir(env)
    if not isinstance(call, str) or not call or base is None:
        return True
    folder = base / "calls"
    key = hashlib.sha256(f"{payload.get('session_id')}:{call}".encode()).hexdigest()[:32]
    try:
        folder.mkdir(parents=True, exist_ok=True)
        (folder / key).touch(exist_ok=False)
    except FileExistsError:
        return False
    except OSError:
        return True
    limit = time.time() - MAX_CALL_AGE
    for entry in folder.iterdir():
        try:
            if entry.stat().st_mtime < limit:
                entry.unlink()
        except OSError:
            continue
    return True
