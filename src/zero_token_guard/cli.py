"""Command-line interface.

Subcommands so far: `hook` (run by Claude Code after each edit), `scan` (manual scans, CI
and the pre-commit check), `install` and `uninstall` (add or remove the hook in Claude Code's
settings, or with --git-hook the pre-commit check) and `doctor` (check the setup).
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
        description="Run by Claude Code after an edit or a shell command. Reads the payload "
        "from stdin. Not meant to be run by hand.",
    )
    scan = commands.add_parser(
        "scan",
        help="Scan files, folders or the staged changes, and list every finding.",
        description="Scan files and folders (default: the current folder) or, with --staged, "
        "what git would commit. Exit codes, the same in every format: 0 = no problems, "
        "1 = problems found, 2 = the scan could not run.",
    )
    scan.add_argument("paths", nargs="*", help="files or folders to scan (default: .)")
    scan.add_argument(
        "--staged", action="store_true", help="scan the content staged in git instead"
    )
    scan.add_argument(
        "--agent-config",
        action="store_true",
        help="only the files that control a coding agent (.claude/settings.json, .mcp.json, "
        "CLAUDE.md, skills...): review a project before you open it with an agent",
    )
    scan.add_argument(
        "--min-severity",
        choices=SEVERITIES,
        help="lowest severity to report (default: the config file's, else high)",
    )
    scan.add_argument(
        "--format",
        choices=("text", "json", "sarif"),
        default="text",
        help="text for people (default), json, or sarif for GitHub code scanning",
    )
    scan.add_argument("--output", metavar="FILE", help="write the report to FILE, not stdout")
    install = commands.add_parser(
        "install",
        help="Add the hook to Claude Code's settings (this project, --global) or --git-hook.",
        description="Add the zero-token-guard hook to Claude Code's settings: "
        ".claude/settings.json in the current folder, or with --global the user settings "
        "(~/.claude/settings.json) so it protects every project. Other settings and hooks "
        "are kept, the file is backed up first, and running it again changes nothing. "
        "With --git-hook, add the pre-commit check to this git repository instead.",
    )
    add_scope_options(install)
    uninstall = commands.add_parser(
        "uninstall",
        help="Remove the hook from Claude Code's settings (this project, --global) or --git-hook.",
        description="Remove only the zero-token-guard hook from Claude Code's settings; every "
        "other setting and hook is kept; with --git-hook, remove the pre-commit check and "
        "put back the hook it replaced. Nothing changes if it is not installed.",
    )
    add_scope_options(uninstall)
    commands.add_parser(
        "doctor",
        help="Check that everything works, and show how to fix what does not.",
        description="Check the version, the Claude Code hook (this project and global), the "
        "pre-commit check, the config file, the detectors, access to the package registries "
        "and the commit email. Exit code 1 if something needs attention.",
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


# Correccion - Poll: every command but the hook writes UTF-8, so names with accents are not garbled
def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "hook":
        return run_hook()  # writes UTF-8 bytes itself
    utf8_output()
    if args.command == "scan":
        return run_scan(args)
    if args.command in ("install", "uninstall"):
        return run_settings_change(args)
    if args.command == "doctor":
        from zero_token_guard.doctor import run_doctor

        return run_doctor(sys.stdout)
    parser.print_help()
    return 0


def utf8_output() -> None:
    """Write stdout and stderr as UTF-8, and never crash on a character that cannot be shown.

    On Windows, Python 3.11 to 3.14 write to a pipe in the old ANSI code page (cp1252), so
    `módulo/café.py` turned into `m?dulo/caf?.py` in Git Bash, the VS Code terminal and the
    output of the git hook, which all expect UTF-8. A Windows console is not affected: Python
    already writes to it in Unicode.
    """
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")


# Correccion - Poll: the output encoding is now set for every command in main()
# Correccion - Poll: the report can be JSON or SARIF, and go to a file (#123)
def run_scan(args: argparse.Namespace) -> int:
    from pathlib import Path

    from zero_token_guard.findings import Severity
    from zero_token_guard.scan import run_scan as scan

    severity = Severity.parse(args.min_severity) if args.min_severity else None
    return scan(
        args.paths,
        staged=args.staged,
        min_severity=severity,
        agent_config=args.agent_config,
        output_format=args.format,
        output=Path(args.output) if args.output else None,
    )


def add_scope_options(command: argparse.ArgumentParser) -> None:
    """`--project` (default), `--global` or `--git-hook`: what to install or remove."""
    where = command.add_mutually_exclusive_group()
    where.add_argument(
        "--project",
        dest="scope",
        action="store_const",
        const="project",
        default="project",
        help="this project only: .claude/settings.json in the current folder (default)",
    )
    where.add_argument(
        "--global",
        dest="scope",
        action="store_const",
        const="global",
        help="every project: Claude Code's user settings (~/.claude/settings.json)",
    )
    where.add_argument(
        "--git-hook",
        dest="scope",
        action="store_const",
        const="git-hook",
        help="the pre-commit check: a git hook that scans every commit of this repository",
    )
    command.add_argument(
        "--no-claude-md",
        action="store_true",
        help="leave CLAUDE.md alone (by default install adds the security rules for Claude "
        "to it, and uninstall removes them)",
    )


def settings_paths(scope: str):
    """(the file to change, the other location) for `--project` or `--global`."""
    from pathlib import Path

    from zero_token_guard.install import global_settings, project_settings

    project, user = project_settings(Path.cwd()), global_settings()
    return (user, project) if scope == "global" else (project, user)


def run_settings_change(args: argparse.Namespace) -> int:
    """`install` or `uninstall`; exit 1 when the settings file cannot be changed safely."""
    from zero_token_guard.install import SettingsError, install, uninstall

    try:
        if args.scope == "git-hook":
            from pathlib import Path

            from zero_token_guard.git_hook import install_git_hook, uninstall_git_hook

            change_hook = install_git_hook if args.command == "install" else uninstall_git_hook
            result = change_hook(Path.cwd())
        else:
            change = install if args.command == "install" else uninstall
            path, other = settings_paths(args.scope)
            result = change(path, other=other)
    except SettingsError as error:
        print(f"zero-token-guard: {error}", file=sys.stderr)
        return 1
    print(f"zero-token-guard: {result.message}")
    if args.scope == "git-hook" or args.no_claude_md:
        return 0
    return change_claude_md(args)


def change_claude_md(args: argparse.Namespace) -> int:
    """Add the security rules to CLAUDE.md on install, remove them on uninstall (#32)."""
    from pathlib import Path

    from zero_token_guard.claude_md import (
        add_snippet,
        global_claude_md,
        project_claude_md,
        remove_snippet,
    )
    from zero_token_guard.install import SettingsError

    path = global_claude_md() if args.scope == "global" else project_claude_md(Path.cwd())
    try:
        message = (add_snippet if args.command == "install" else remove_snippet)(path)
    except SettingsError as error:
        print(f"zero-token-guard: {error}", file=sys.stderr)
        return 1
    print(f"zero-token-guard: {message}")
    return 0
