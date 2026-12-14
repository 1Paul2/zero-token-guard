"""`zero-token-guard doctor` (issue #25): is everything working, and how to fix what is not.

One line per check, `OK`, `WARN` or `--` (optional or does not apply), with a one-line fix
under each warning. The whole report fits on one screen. Exit code 1 if anything is WARN.

The hook is silent when a file is clean and also when it fails, so this command does not trust
the settings alone: it runs the installed hook on a file with a known problem (selftest.py), and
shows the checks that failed in the last days (failures.py).

The only network traffic is the package checks: they ask PyPI and npm about one well-known
package name each, and OSV about one version of it, exactly like the packages and
vulnerabilities detectors do (privacy.py).
"""

from __future__ import annotations

import os
import platform
import shutil
import time
from collections.abc import Callable, Mapping
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import TextIO

from zero_token_guard import __version__
from zero_token_guard.commit_email import OK as EMAIL_OK
from zero_token_guard.commit_email import SKIP as EMAIL_SKIP
from zero_token_guard.commit_email import check_commit_email
from zero_token_guard.config import DETECTOR_NAMES, Config, load_config
from zero_token_guard.detectors.packages import osv
from zero_token_guard.detectors.packages import registry as packages
from zero_token_guard.failures import recent
from zero_token_guard.git_hook import HOOK_NAME, hooks_dir, is_ours
from zero_token_guard.install import (
    SettingsError,
    SettingsFile,
    global_settings,
    installed_commands,
    is_outdated,
    project_settings,
)
from zero_token_guard.offline import NetworkMemory
from zero_token_guard.selftest import run_hook_test, trusted_start

OK, WARN, INFO = "OK", "WARN", "--"

#: Asked to check that the registries answer: small, old and never going away.
PROBES = ((packages.PYPI, "six"), (packages.NPM, "is-number"))
#: Asked to check that OSV answers (#48).
OSV_PROBE = (packages.PYPI, "six", "1.16.0")


@dataclass(frozen=True)
class Check:
    status: str
    name: str
    detail: str
    fix: str = ""


# --- the checks -------------------------------------------------------------------------------


def program_found(command: str, which: Callable[[str], str | None] = shutil.which) -> bool:
    """Whether the program a hook command starts exists on this machine."""
    if command.startswith('"'):
        return Path(command[1 : command.find('"', 1)]).is_file()
    words = command.split()
    return bool(words) and which(words[0]) is not None


def _shown(path: Path, cwd: Path) -> str:
    """`path` relative to the current folder when it is inside it, to keep lines short."""
    try:
        return str(path.relative_to(cwd))
    except ValueError:
        return str(path)


def hooks_turned_off_in(cwd: Path, env: Mapping[str, str]) -> Path | None:
    """The settings file whose `disableAllHooks` keeps Claude Code from running any hook. The
    most specific file that has the setting decides, so a project can turn them on again."""
    project = project_settings(cwd)
    for path in (project.with_name("settings.local.json"), project, global_settings(env)):
        try:
            data = SettingsFile.read(path).data
        except SettingsError:
            continue
        if "disableAllHooks" in data:
            return path if data["disableAllHooks"] is True else None
    return None


# Correccion - Poll: ya no dice OK cuando los hooks estan apagados en la configuracion
def check_claude_hook(cwd: Path, env: Mapping[str, str], which=shutil.which) -> Check:
    name = "Claude Code hook"
    found: dict[str, list[str]] = {}
    outdated: set[str] = set()
    places = {"this project": project_settings(cwd), "global": global_settings(env)}
    for place, path in places.items():
        try:
            data = SettingsFile.read(path).data
            found[place] = installed_commands(data)
            if is_outdated(data):
                outdated.add(place)
        except SettingsError as error:
            return Check(WARN, name, str(error), f"edit {path}, then run zero-token-guard doctor")
    where = [place for place, commands in found.items() if commands]
    if not where:
        return Check(
            WARN,
            name,
            "not installed, so Claude's edits are not checked",
            "zero-token-guard install (this project) or zero-token-guard install --global",
        )
    off = hooks_turned_off_in(cwd, env)
    if off is not None:
        shown = _shown(off, cwd)
        return Check(
            WARN,
            name,
            f"installed, but disableAllHooks is on in {shown}, so it never runs",
            f"remove disableAllHooks from {shown}",
        )
    if len(where) == 2:
        return Check(
            WARN,
            name,
            "installed in this project and globally, so it runs twice after each edit",
            "zero-token-guard uninstall (keeps the global one)",
        )
    [place] = where
    command = found[place][0]
    flag = " --global" if place == "global" else ""
    if not program_found(command, which):
        return Check(
            WARN,
            name,
            f"installed ({place}), but the program it runs was not found: {command}",
            f"zero-token-guard uninstall{flag}, then zero-token-guard install{flag}",
        )
    if place in outdated:
        return Check(
            WARN,
            name,
            f"installed ({place}) by an earlier version, so some checks do not run",
            f"zero-token-guard install{flag}",
        )
    return Check(OK, name, f"installed ({place}: {_shown(places[place], cwd)})")


def check_hook_works(
    cwd: Path,
    env: Mapping[str, str],
    which=shutil.which,
    hook_test: Callable[[list[str]], str] = run_hook_test,
) -> Check | None:
    """Run the installed hook. None when there is nothing to run: check_claude_hook says why."""
    name = "hook test"
    commands: list[str] = []
    for path in (project_settings(cwd), global_settings(env)):
        try:
            commands += installed_commands(SettingsFile.read(path).data)
        except SettingsError:
            continue
    if not commands or not program_found(commands[0], which):
        return None
    start = trusted_start(commands[0], cwd, which)
    if start is None:
        return Check(
            INFO,
            name,
            "not done, the hook runs another installation of zero-token-guard",
            "run doctor with that installation to test it",
        )
    problem = hook_test(start)
    if not problem:
        return Check(OK, name, "a known problem is reported, and a clean file is not")
    return Check(
        WARN,
        name,
        f"{problem}, so edits are not checked",
        "reinstall it (pip install --force-reinstall zero-token-guard), then run doctor again",
    )


def check_failures(env: Mapping[str, str]) -> Check | None:
    """The checks that failed in the last days. None when there were none."""
    failures = recent(env)
    if not failures:
        return None
    date, error = failures[-1]
    times = "once" if len(failures) == 1 else f"{len(failures)} times"
    day = time.strftime("%Y-%m-%d", time.localtime(date))
    return Check(
        INFO,
        "failed checks",
        f"{times} in the last 7 days, the last one on {day} ({one_error(error)})",
        "if it goes on, report it: https://github.com/1Paul2/zero-token-guard/issues",
    )


def one_error(text: str) -> str:
    """The text of a failure, short and without strange characters: it is read from a file."""
    return "".join(c for c in text if c.isprintable())[:60]


def check_git_hook(cwd: Path) -> Check:
    name = "pre-commit check"
    try:
        hook = hooks_dir(cwd) / HOOK_NAME
    except SettingsError:
        return Check(INFO, name, "not a git repository")
    if is_ours(hook):
        return Check(OK, name, "installed")
    return Check(INFO, name, "not installed (optional)", "zero-token-guard install --git-hook")


# Correccion - Poll: counts the detectors, so the line stays short as they grow (#155)
def check_config(config: Config, cwd: Path) -> list[Check]:
    if config.path is None:
        where = Check(OK, "config", "no .zero-token-guard.toml found, defaults used")
    else:
        shown = _shown(config.path, cwd)
        if config.problems:
            where = Check(WARN, "config", config.warning(), f"edit {shown}")
        else:
            where = Check(OK, "config", shown)
    active = [d.name for d in config.detectors()]
    off = [n for n in DETECTOR_NAMES if n not in active]
    total = len(DETECTOR_NAMES)
    detail = f"{len(active)} of {total} on (off: {', '.join(off)})" if off else f"all {total} on"
    if not active:
        detectors = Check(WARN, "detectors", "all turned off", "remove [detectors] from the config")
    else:
        detectors = Check(OK, "detectors", detail)
    return [where, detectors]


def check_registries(config: Config, registry: packages.Registry | None = None) -> Check:
    name = "package registries"
    if packages.DETECTOR_NAME in config.disabled:
        return Check(INFO, name, "not used: the packages detector is off")
    registry = registry or packages.default_registry()
    with ThreadPoolExecutor(max_workers=len(PROBES)) as pool:
        answers = list(pool.map(lambda probe: registry.lookup(*probe), PROBES))
    failed = [eco for (eco, _), info in zip(PROBES, answers, strict=True) if info is None]
    if not failed:
        return Check(OK, name, "PyPI and npm answered")
    names = " and ".join({"pypi": "PyPI", "npm": "npm"}[eco] for eco in failed)
    return Check(
        WARN,
        name,
        f"{names} did not answer, so package checks are skipped",
        "check the internet connection or proxy; every other check still works offline",
    )


def check_vulnerability_database(
    config: Config, database: osv.VulnerabilityDatabase | None = None
) -> Check:
    name = "vulnerability database"
    if osv.DETECTOR_NAME in config.disabled:
        return Check(INFO, name, "not used: the vulnerabilities detector is off")
    database = database or osv.default_database()
    try:
        answer = database.query([OSV_PROBE])
    except Exception:
        answer = None
    if answer is not None:
        return Check(OK, name, "OSV answered")
    return Check(
        WARN,
        name,
        "OSV did not answer, so known-vulnerability checks are skipped",
        "check the internet connection or proxy; every other check still works offline",
    )


def check_email(cwd: Path, config: Config) -> Check:
    name = "commit email"
    try:
        hooks_dir(cwd)
    except SettingsError:
        return Check(INFO, name, "not a git repository")
    result = check_commit_email(cwd, config)
    if result.status == EMAIL_OK:
        return Check(OK, name, result.reason)
    if result.status == EMAIL_SKIP:
        return Check(INFO, name, result.reason)
    return Check(
        WARN,
        name,
        f"{result.reason}; it becomes public when you push to GitHub",
        "copy your noreply address from https://github.com/settings/emails, then: "
        'git config user.email "<that address>"',
    )


def run_checks(
    cwd: Path,
    env: Mapping[str, str] | None = None,
    registry: packages.Registry | None = None,
    which=shutil.which,
    database: osv.VulnerabilityDatabase | None = None,
    hook_test: Callable[[list[str]], str] = run_hook_test,
) -> list[Check]:
    env = os.environ if env is None else env
    config = load_config(cwd, env)
    python = f"Python {platform.python_version()}"
    registries = check_registries(config, registry)
    vulnerabilities = check_vulnerability_database(config, database)
    if WARN not in (registries.status, vulnerabilities.status):
        # The servers answer again: the hook must not keep skipping them (#94).
        NetworkMemory.default(env).forget()
    checks = [
        Check(OK, "version", f"zero-token-guard {__version__}, {python}"),
        check_claude_hook(cwd, env, which),
        check_hook_works(cwd, env, which, hook_test),
        check_failures(env),
        check_git_hook(cwd),
        *check_config(config, cwd),
        registries,
        vulnerabilities,
        check_email(cwd, config),
    ]
    return [check for check in checks if check is not None]


# --- the report -------------------------------------------------------------------------------


def format_report(checks: list[Check]) -> str:
    lines = []
    for check in checks:
        lines.append(f"{check.status:<4}  {check.name}: {check.detail}")
        if check.fix and check.status != OK:
            lines.append(f"      fix: {check.fix}")
    return "\n".join(lines) + "\n"


def run_doctor(
    out: TextIO,
    cwd: Path | None = None,
    env: Mapping[str, str] | None = None,
    registry: packages.Registry | None = None,
    which=shutil.which,
    database: osv.VulnerabilityDatabase | None = None,
    hook_test: Callable[[list[str]], str] = run_hook_test,
) -> int:
    checks = run_checks(cwd or Path.cwd(), env, registry, which, database, hook_test)
    out.write(format_report(checks))
    return 1 if any(check.status == WARN for check in checks) else 0
