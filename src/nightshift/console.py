"""Console set-up (SPEC §17, §20): UTF-8 with errors='replace', so a piped '→' never crashes (L11), line-buffered
so piped output (a log file, a CI job) shows each line at once, a framed line for the one address a judge must not
miss, and the demo's aligned terminal voice."""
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


class StoryPrinter:
    """The demo's terminal voice (12_POLISH D): short aligned lines with a tag, the story beats framed, and
    identical traffic lines in a row folded into one line with a count (no walls of repeated 401s)."""

    TAGS = (("answer key checked (after the decision): ", "graded"), ("Night Shift: ", "agent"),
            ("attacker ", "traffic"), ("user ", "traffic"))

    def __init__(self, out=print):
        self.out = out
        self.pending, self.count = None, 0

    def flush(self):
        if self.pending is not None:
            self.out(self.pending + (f"  (x{self.count})" if self.count > 1 else ""))
        self.pending, self.count = None, 0

    def __call__(self, line=""):
        line = str(line)
        for prefix, tag in self.TAGS:
            if line.startswith(prefix):
                body = line[len(prefix):] if tag != "traffic" else line
                text = f"  {tag:<8}| {body}"
                if tag == "traffic":
                    if text == self.pending:
                        self.count += 1
                        return
                    self.flush()
                    self.pending, self.count = text, 1
                    return
                self.flush()
                self.out(text)
                return
        self.flush()
        if " >>> " in line and line.startswith("["):
            self.out("")
            self.out(line)
            self.out("")
            return
        self.out(line)
