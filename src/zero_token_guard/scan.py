"""`zero-token-guard scan`: run the detectors outside Claude Code (issue #27).

For people, CI and the pre-commit check (#28):

    zero-token-guard scan                 # the current folder
    zero-token-guard scan src app.py      # files and folders
    zero-token-guard scan --staged        # what `git commit` would record
    zero-token-guard scan --min-severity medium
    zero-token-guard scan --agent-config  # only settings and instructions of agents
    zero-token-guard scan --format sarif --output results.sarif   # for GitHub (#123)

Unlike the hook, a manual scan lists every finding (no "+N more"), never stays silent about a
finding it already reported (no session memory), shows the severity of each finding, and has
no time budget. The config file (#22) still applies: ignored paths, size limit, detectors.

With --staged it also runs the commit email check (#29): by default it only warns.

A Python file with a syntax error is checked except for the code around the error, and the scan
says so (#194).

Exit codes: 0 = clean, 1 = findings (or a commit email blocked by the config file), 2 = the
scan could not run (bad arguments, not a git repository for --staged).
"""

from __future__ import annotations

import os
import platform
import subprocess
import sys
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path
from typing import TextIO

from zero_token_guard.commit_email import BLOCK, check_commit_email
from zero_token_guard.config import Config, load_config
from zero_token_guard.detectors import Detector, SourceFile
from zero_token_guard.detectors.agent_config import controls_agent
from zero_token_guard.filters import SKIP_DIRS, FileFilter
from zero_token_guard.findings import Finding, Severity, at_least
from zero_token_guard.formatter import display_path, format_findings
from zero_token_guard.report import to_json, to_sarif
from zero_token_guard.runner import ScanResult, decode_source, scan_file, scan_source

EXIT_CLEAN = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2

#: Git commands get this long; `git` is local, so this only guards against a hung process.
GIT_TIMEOUT = 30

#: At most this many files with a syntax error are listed.
MAX_BROKEN = 10


class ScanError(Exception):
    """The scan cannot run; the message is shown to the user."""


def iter_files(paths: Iterable[Path], file_filter: FileFilter) -> list[Path]:
    """Every file under `paths` that the filter accepts. Excluded folders are not entered."""
    found: list[Path] = []
    for path in paths:
        if path.is_dir():
            for folder, subfolders, names in os.walk(path):
                subfolders[:] = sorted(d for d in subfolders if d.casefold() not in SKIP_DIRS)
                found += [Path(folder) / name for name in sorted(names)]
        elif path.exists():
            found.append(path)
        else:
            raise ScanError(f"{path}: no such file or folder")
    return [path for path in found if file_filter.should_scan(path)]


def git(args: Sequence[str], cwd: Path) -> bytes:
    """Run a git command (never through a shell) and return its output."""
    try:
        completed = subprocess.run(
            ["git", *args], cwd=cwd, capture_output=True, timeout=GIT_TIMEOUT, check=False
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise ScanError(f"git could not run ({type(error).__name__})") from None
    if completed.returncode != 0:
        detail = completed.stderr.decode("utf-8", "replace").strip().splitlines()
        raise ScanError(detail[0] if detail else f"git {args[0]} failed")
    return completed.stdout


def repo_root(cwd: Path) -> Path:
    return Path(git(["rev-parse", "--show-toplevel"], cwd).decode("utf-8").strip())


# Correccion - Poll: a staged file that starts with a byte order mark is scanned too
def staged_sources(root: Path, file_filter: FileFilter) -> list[SourceFile]:
    """The staged version of every added, copied, modified or renamed file."""
    names = git(["diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z"], root)
    sources = []
    for raw in names.split(b"\0"):
        if not raw:
            continue
        name = raw.decode("utf-8", "surrogateescape")
        path = root / name
        data = git(["show", f":{name}"], root)
        if file_filter.skip_reason_for_content(path, data) is None:
            sources.append(SourceFile(path, decode_source(data)))
    return sources


# Correccion - Poll: ya no se dice "no problems found" de un archivo que no se pudo leer
# Correccion - Poll: --agent-config scans only the files that control a coding agent (#175),
# also the ones with its instructions (#176)
# Correccion - Poll: writes the report as text, JSON or SARIF, to stdout or to a file (#123)
def run_scan(
    paths: Sequence[str],
    staged: bool = False,
    min_severity: Severity | None = None,
    out: TextIO | None = None,
    err: TextIO | None = None,
    cwd: Path | None = None,
    env: Mapping[str, str] | None = None,
    config: Config | None = None,
    detectors: Sequence[Detector] | None = None,
    agent_config: bool = False,
    output_format: str = "text",
    output: Path | None = None,
) -> int:
    out = out or sys.stdout
    err = err or sys.stderr
    cwd = cwd or Path.cwd()
    try:
        root = repo_root(cwd) if staged else cwd
        config = config or load_config(root, env)
        file_filter = FileFilter(
            root=root, ignore_patterns=config.ignore, max_bytes=config.max_file_size
        )
        active = config.detectors() if detectors is None else detectors
        result = ScanResult()
        email = None
        if staged:
            if paths:
                raise ScanError("--staged scans what is staged; do not give paths too")
            for source in staged_sources(root, file_filter):
                if not agent_config or controls_agent(source.path):
                    _add(result, scan_source(source, active))
            email = check_commit_email(root, config)
        else:
            targets = [cwd / p for p in paths] if paths else [cwd]
            for path in iter_files(targets, file_filter):
                if not agent_config or controls_agent(path):
                    _add(result, scan_file(path, active))
    except ScanError as error:
        err.write(f"zero-token-guard: {error}\n")
        return EXIT_ERROR

    if config.problems:
        err.write(f"zero-token-guard: {config.warning()}\n")
    if result.errors:
        err.write(f"zero-token-guard: some checks did not run ({', '.join(result.errors)})\n")
    if result.broken:
        err.write(_broken_files(result.broken, root))
    if email is not None and email.message:
        err.write(email.message)
    # A warning never stops the commit; only mode = "block" in the config file does.
    blocked = email is not None and email.status == BLOCK
    findings: list[Finding] = at_least(result.findings, min_severity or config.min_severity)
    if output_format == "json":
        report = to_json(findings, root)
    elif output_format == "sarif":
        report = to_sarif(findings, root)
    elif findings:
        report = format_findings(findings, root=root, limit=None, show_severity=True)
    elif blocked:
        report = ""
    else:
        complete = not (result.errors or result.broken)
        where = "" if complete else " in the code that was checked"
        report = f"zero-token-guard: no problems found{where}\n"
    if output is None:
        out.write(report)
    else:
        try:
            (cwd / output).write_text(report, encoding="utf-8", newline="\n")
        except OSError as error:
            err.write(f"zero-token-guard: {output}: cannot write the report ({error.strerror})\n")
            return EXIT_ERROR
    return EXIT_FINDINGS if findings or blocked else EXIT_CLEAN


def _broken_files(broken: Sequence[tuple[Path, int]], root: Path) -> str:
    """One line for each Python file that could only be checked in part."""
    python = ".".join(platform.python_version_tuple()[:2])
    lines = [
        f"zero-token-guard: {display_path(path, root)}:{line}  Python {python} cannot read this "
        "line (syntax error), so the code around it was not checked"
        for path, line in broken[:MAX_BROKEN]
    ]
    if len(broken) > MAX_BROKEN:
        lines.append(f"zero-token-guard: +{len(broken) - MAX_BROKEN} more files like these")
    return "\n".join(lines) + "\n"


def _add(total: ScanResult, result: ScanResult) -> None:
    total.findings.extend(result.findings)
    total.errors.extend(result.errors)
    total.broken.extend(result.broken)
