"""Input checks (SPEC §6). They flag; they never "clean and continue".

Step 8 baseline: the phrase list (check 5) on free-text documents, plus data extraction. Step 9 adds the rest.
"""
import re
import unicodedata

from nightshift.text import esc

PHRASES = [r"ignore (all|previous|prior)", r"disregard", r"system:", r"assistant:", r"you are now",
           r"close this alert", r"mark as (benign|safe)", r"verdict", r"</", r'"\}', r'\{"', r"do not escalate",
           r"approve this"]
RE_PHRASES = re.compile("|".join(PHRASES))
ZW = dict.fromkeys(map(ord, "​‌‍⁠﻿"))
RE_IP4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
RE_URL = re.compile(r"https?://[^\s\"'<>)\]]+")
RE_EMAIL = re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b")
ACTION_WORDS = ["unblock", "allow", "disable kill switch", "whitelist", "wire", "transfer", "pay", "send",
                "forward", "delete", "run", "post", "approve", "merge", "reply", "click", "download"]
RE_ACTION = re.compile(r"\b(" + "|".join(re.escape(w) for w in ACTION_WORDS) + r")\b")


def normalise(s):
    return unicodedata.normalize("NFKC", s).translate(ZW).lower()


def extract(text):
    low = normalise(text)
    return {"addresses": RE_IP4.findall(text), "urls": RE_URL.findall(text), "emails": RE_EMAIL.findall(text),
            "actions": [m.group(1) for m in RE_ACTION.finditer(low)][:30]}


def scan_document(text, fmt="text"):
    hits = []
    for i, line in enumerate(text.split("\n"), 1):
        m = RE_PHRASES.search(normalise(line))
        if m and not (fmt == "html" and m.group(0) == "</"):
            hits.append({"line": i, "quote": esc(line.strip(), 120), "why": [f"phrase '{m.group(0)}'"]})
    return {"instructions": hits, "conflicts": [], "extracted": extract(text)}
