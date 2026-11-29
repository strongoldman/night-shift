"""Console set-up: UTF-8 with errors='replace', so a piped '→' never crashes (L11), line-buffered so piped output
(a log file, a CI job) shows each line at once, and a framed line for the one address a judge must not miss."""
import sys


def setup_console():
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)
        except (AttributeError, ValueError):
            pass


def framed(text):
    """Three lines: the text inside a plain ASCII frame (readable on every console)."""
    bar = "+" + "-" * (len(text) + 2) + "+"
    return "\n".join([bar, f"| {text} |", bar])
