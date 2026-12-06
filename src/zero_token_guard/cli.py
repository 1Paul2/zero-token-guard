"""Command-line interface.

Subcommands so far: `hook` (run by Claude Code after each edit). The `install`, `uninstall`,
`doctor` and `scan` subcommands are added by their own issues.
"""

import argparse

from zero_token_guard import __version__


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
    parser.print_help()
    return 0
