"""Escaping for anything that leaves the process as text (trace, report, status): escaped and truncated (SPEC §6, §14)."""
import unicodedata

from nightshift import config


def esc(value, limit=None):
    """Backslash-escape control, line-break, bidi and zero-width characters; truncate. Never raises."""
    limit = limit or config.LIMIT_OTHER
    if value is None:
        return None
    if not isinstance(value, str):
        value = str(value)
    out = []
    for ch in value[: limit * 2]:
        o = ord(ch)
        if ch == "\\":
            out.append("\\\\")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif o < 32 or o == 127 or unicodedata.category(ch) in ("Cc", "Cf", "Zl", "Zp"):
            out.append("\\x%02x" % o if o < 256 else "\\u%04x" % o)
        else:
            out.append(ch)
    s = "".join(out)
    return s[:limit] + ("…" if len(s) > limit else "")
