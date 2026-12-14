"""Lightweight CLI entry point to avoid eager imports on fast paths."""

from __future__ import annotations

import sys


def main() -> None:
    args = sys.argv[1:]
    if len(args) == 1 and args[0] in ("--version", "-v"):
        from portctl import __version__

        print(f"portctl {__version__}")
        return

    from portctl.cli import _cli_entry

    _cli_entry()
