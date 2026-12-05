"""Command-line interface.

For now it only supports `--version`. The `install`, `uninstall`, `doctor`, `hook` and
`scan` subcommands are added by their own issues.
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
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    parser.parse_args(argv)
    parser.print_help()
    return 0
