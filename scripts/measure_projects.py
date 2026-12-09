"""Scan real open source projects and notice when the number of reports changes (issue #178).

    python scripts/measure_projects.py                  # compare with tests/projects.json
    python scripts/measure_projects.py --show           # also print every report
    python scripts/measure_projects.py --update         # accept the new numbers
    python scripts/measure_projects.py --folder work    # keep the copies, to run it again

Well-known projects have few real vulnerabilities, so nearly every report on them is a false
positive or a matter of taste. A rule change that adds many reports here would annoy users.

Each project is fixed to one commit: the numbers change only when the rules do. The code is
downloaded with git and only read, never run. The package checks are left out, because the
answers of PyPI, npm and OSV change every day. Runs every week in GitHub Actions (projects.yml),
not on each pull request, because it downloads about 100 MB.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from zero_token_guard.config import Config  # noqa: E402
from zero_token_guard.filters import FileFilter  # noqa: E402
from zero_token_guard.findings import Finding, at_least  # noqa: E402
from zero_token_guard.formatter import format_finding  # noqa: E402
from zero_token_guard.runner import scan_file  # noqa: E402
from zero_token_guard.scan import iter_files  # noqa: E402

EXPECTED = ROOT / "tests" / "projects.json"


def download(repository: str, commit: str, folder: Path) -> Path:
    """The files of one commit, without the history. A copy that is already there is reused."""
    target = folder / f"{repository.replace('/', '-')}-{commit[:12]}"
    if (target / ".git" / "downloaded").exists():
        return target
    target.mkdir(parents=True, exist_ok=True)
    url = f"https://github.com/{repository}.git"
    for command in (
        ["init", "--quiet"],
        # Some test files have names longer than Windows allows by default.
        ["config", "core.longpaths", "true"],
        # Line endings as they are in the project, so every system counts the same.
        ["config", "core.autocrlf", "false"],
        ["fetch", "--quiet", "--depth", "1", url, commit],
        ["checkout", "--quiet", "FETCH_HEAD"],
    ):
        subprocess.run(["git", *command], cwd=target, check=True, timeout=600)
    (target / ".git" / "downloaded").touch()
    return target


def reports(folder: Path) -> list[Finding]:
    """What a user with the default settings sees, without the package checks."""
    config = Config(disabled=frozenset({"packages", "vulnerabilities"}))
    file_filter = FileFilter(root=folder, max_bytes=config.max_file_size)
    found: list[Finding] = []
    for path in iter_files([folder], file_filter):
        found += scan_file(path, config.detectors()).findings
    return at_least(found, config.min_severity)


def count(findings: list[Finding]) -> dict[str, int]:
    return dict(sorted(Counter(finding.rule_id for finding in findings).items()))


def differences(expected: dict[str, int], now: dict[str, int]) -> list[str]:
    return [
        f"{rule}: {expected.get(rule, 0)} before, {now.get(rule, 0)} now"
        for rule in sorted(expected.keys() | now.keys())
        if expected.get(rule, 0) != now.get(rule, 0)
    ]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--update", action="store_true", help="accept the new numbers")
    parser.add_argument("--show", action="store_true", help="print every report")
    parser.add_argument("--folder", type=Path, help="keep the downloaded projects here")
    args = parser.parse_args(argv)
    sys.stdout.reconfigure(encoding="utf-8")

    projects = json.loads(EXPECTED.read_text(encoding="utf-8"))
    changed = False
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as temporary:
        folder = (args.folder or Path(temporary)).resolve()
        for project in projects:
            name = f"{project['repository']} {project['version']}"
            copy = download(project["repository"], project["commit"], folder)
            findings = reports(copy)
            now = count(findings)
            print(f"{name}: {sum(now.values())} reports")
            for line in differences(project["reports"], now):
                changed = True
                print(f"  changed  {line}")
            if args.show:
                for finding in findings:
                    print(f"  {format_finding(finding, copy)}")
            project["reports"] = now
    if args.update and changed:
        EXPECTED.write_text(json.dumps(projects, indent=2) + "\n", encoding="utf-8", newline="\n")
        print(f"updated {EXPECTED.relative_to(ROOT).as_posix()}")
    elif changed:
        print("the numbers changed: check the new reports, then run this again with --update")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
