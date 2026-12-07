"""Command-line interface.

Subcommands so far: `hook` (run by Claude Code after each edit), `scan` (manual scans, CI
and the pre-commit check) and `install` (add the hook to Claude Code's settings). The
`uninstall` and `doctor` subcommands are added by their own issues.
"""

import argparse
import sys

from zero_token_guard import __version__

SEVERITIES = ("low", "medium", "high", "critical")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="zero-token-guard",
        description="Local security layer for AI coding agents that costs zero tokens "
        "when your code is clean.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    commands = parser.add_subparsers(dest="command", metavar="<command>")
    commands.add_parser(
        "hook",
        help="Claude Code hook entry point: reads the tool call JSON from stdin.",
        description="Run by Claude Code after a file-editing tool. Reads the JSON payload "
        "from stdin. Not meant to be run by hand.",
    )
    scan = commands.add_parser(
        "scan",
        help="Scan files, folders or the staged changes, and list every finding.",
        description="Scan files and folders (default: the current folder) or, with --staged, "
        "what git would commit. Exit codes: 0 = no problems, 1 = problems found, "
        "2 = the scan could not run.",
    )
    scan.add_argument("paths", nargs="*", help="files or folders to scan (default: .)")
    scan.add_argument(
        "--staged", action="store_true", help="scan the content staged in git instead"
    )
    scan.add_argument(
        "--min-severity",
        choices=SEVERITIES,
        help="lowest severity to report (default: the config file's, else high)",
    )
    commands.add_parser(
        "install",
        help="Add the hook to this project's Claude Code settings (.claude/settings.json).",
        description="Add the zero-token-guard hook to .claude/settings.json in the current "
        "folder. Other settings and hooks are kept, the file is backed up first, and running "
        "it again changes nothing.",
    )
    return parser


def run_hook() -> int:
    """Run the hook. Even a broken installation (a module that fails to import) must not
    break the user's session, so the import itself is protected and ends with exit 0."""
    try:
        from zero_token_guard import hook
    except Exception:
        return 0
    return hook.main()


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "hook":
        return run_hook()
    if args.command == "scan":
        return run_scan(args)
    if args.command == "install":
        return run_install()
    parser.print_help()
    return 0


def run_scan(args: argparse.Namespace) -> int:
    from zero_token_guard.findings import Severity
    from zero_token_guard.scan import run_scan as scan

    for stream in (sys.stdout, sys.stderr):
        # File names the console cannot show must not crash the scan.
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    severity = Severity.parse(args.min_severity) if args.min_severity else None
    return scan(args.paths, staged=args.staged, min_severity=severity)


def run_install() -> int:
    from pathlib import Path

    from zero_token_guard.install import SettingsError, install, project_settings

    try:
        result = install(project_settings(Path.cwd()))
    except SettingsError as error:
        print(f"zero-token-guard: {error}", file=sys.stderr)
        return 1
    print(f"zero-token-guard: {result.message}")
    return 0
