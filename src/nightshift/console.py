"""Console set-up: UTF-8 with errors='replace', so a piped '→' never crashes (L11)."""
import sys


def setup_console():
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
