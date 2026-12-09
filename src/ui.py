"""Lazy entry point for the optional terminal interface."""
from pathlib import Path
import sys


def run_ui(config_path: Path) -> int:
    try:
        from .tui import OperatorApp
    except ImportError as error:
        if not (error.name or "").startswith(("textual", "rich")):
            raise
        print("TUI unavailable · install the optional extra with python -m pip install '.[tui]'.", file=sys.stderr)
        return 3
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        print("TUI unavailable · a terminal is required.", file=sys.stderr)
        return 3
    OperatorApp(config_path).run()
    return 0
