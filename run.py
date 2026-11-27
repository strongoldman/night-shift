"""Night Shift: the single entry point. Usage: python run.py <command> (python3 on macOS / Linux)."""
import os
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(ROOT, "src"))

from nightshift.console import setup_console  # noqa: E402

setup_console()

from nightshift.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main(sys.argv[1:], ROOT))
