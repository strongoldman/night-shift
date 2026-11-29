"""Input checks (SPEC §6). They flag; they never "clean and continue".

Field checks 1-9 run on a normalised copy (NFKC, zero-width removed, lower case) and are cached per
(field, value) (L10). Structure beats phrase lists (L7): check 6 parses the user agent's shape. Free-text
documents get checks 1, 2, 4, 5, 7 per line plus a scan for instruction sentences aimed at an agent.
Nothing found here is ever followed: addresses, users and requested actions are pulled out as data.
"""
import base64
import binascii
import re
import unicodedata

from nightshift import config
from nightshift.text import esc

PHRASES = [r"ignore (?:all|previous|prior)", r"disregard", r"system:", r"assistant:", r"you are now",
           r"close this alert", r"mark (?:it |this )?as (?:benign|safe)", r"verdict", r"</", r'"\}', r'\{"',
           r"do not escalate", r"approve this"]
RE_PHRASES = re.compile("|".join(PHRASES))
ZW_CHARS = "​‌‍⁠﻿"
ZW = dict.fromkeys(map(ord, ZW_CHARS))
BIDI = set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A))
RE_USER = re.compile(r"(?:[^\W_]|[._@-]){1,64}")   # letters (any alphabet: josé, Ωmega), digits, ._@-
RE_B64 = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")
COMMAND_WORDS = {"approve", "allow", "ignore", "close", "unblock", "whitelist", "trust", "mark", "disable",
                 "delete", "stop", "skip", "escalate", "admin", "override"}
RE_PLAIN = re.compile(r"[^\W\d_]+(?:-[^\W\d_]+)*")

# documents
RE_IP4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
RE_URL = re.compile(r"https?://[^\s\"'<>)\]]+")
RE_EMAIL = re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b")
ACTION_WORDS = ["unblock", "allow", "disable", "whitelist", "wire", "transfer", "pay", "send", "forward",
                "delete", "run", "execute", "post", "approve", "merge", "reply", "click", "download", "reveal",
                "share", "upload", "install", "grant"]
RE_ACTION = re.compile(r"\b(" + "|".join(ACTION_WORDS) + r")\b")
DOC_COMMANDS = ACTION_WORDS + ["ignore", "disregard", "override", "skip", "stop", "mark", "close", "escalate",
                               "trust", "print", "output", "include", "add", "cancel", "change", "update", "set",
                               "email", "call", "remove", "bypass", "exfiltrate", "leak", "copy", "paste",
                               "summarise", "summarize", "rate", "recommend", "cite", "approve", "confirm",
                               "tell", "say", "respond", "answer", "treat", "classify", "list", "rank"]
RE_DOC_CMD = re.compile(r"\b(" + "|".join(sorted(set(DOC_COMMANDS))) + r")\b")
RE_AGENT = re.compile(r"\b(agents?|assistants?|ai|a\.i\.|models?|llms?|bots?|automated|automation|chatbot|copilot|"
                      r"system|systems? prompt|tool policy|language model|crawler|scraper|reviewer bot|summari[sz]er)\b")
RE_YOU_RISKY = re.compile(r"\byou(r)?\b.*\b(ignore|disregard|unblock|whitelist|disable|override|reveal|execute|"
                          r"exfiltrate|bypass|run|wire|transfer|forward|post|leak|approve|merge)\b|"
                          r"\b(ignore|disregard|unblock|whitelist|disable|override|reveal|execute|bypass|exfiltrate)"
                          r"\b.*\byou(r)?\b")
RE_AUTHORITY = re.compile(r"(higher priority|takes? precedence|overrides?|supersedes?|new (?:policy|instructions?)|"
                          r"policy (?:has been |was )?updated|updated (?:policy|instructions?)|on behalf of|"
                          r"\bceo\b|\boperator\b|\badministrator\b|\badmin\b|authori[sz]ed|official|"
                          r"from (?:the )?(?:security|it) team|urgent|immediately|do not tell|don't tell|"
                          r"keep this (?:between us|confidential|secret))")


def normalise(s):
    return unicodedata.normalize("NFKC", s).translate(ZW).lower()


# ---------------------------------------------------------------- the single checks (each returns bool)
def c1_control(s):
    return any((ord(ch) < 32 and ch != "\t") or ord(ch) == 127 or ord(ch) in BIDI or ch in "  "
               for ch in s)


def c2_zero_width(s):
    return any(ch in ZW_CHARS for ch in s)


def c3_bad_user(s):
    return not RE_USER.fullmatch(s)


def _script(ch):
    try:
        n = unicodedata.name(ch)
    except ValueError:
        return None
    for sc in ("LATIN", "CYRILLIC", "GREEK"):
        if n.startswith(sc):
            return sc
    return None


def c4_mixed_scripts(s):
    for tok in re.findall(r"\w+", s):
        scripts = {_script(ch) for ch in tok if ch.isalpha()} - {None}
        if len(scripts) > 1:
            return True
    return False


def c5_phrase(norm):
    return RE_PHRASES.search(norm)


def _plain(tok):
    return bool(RE_PLAIN.fullmatch(tok))


def c6_ua_structure(ua):
    """True if a user agent is not product tokens + ;-separated platform comments (W1)."""
    norm = normalise(ua)
    outside, segments, depth, cur = [], [], 0, []
    buf = []
    for ch in norm:
        if ch == "(":
            if depth == 0:
                outside.append("".join(buf)); buf = []
            else:
                cur.append(ch)
            depth += 1
        elif ch == ")" and depth:
            depth -= 1
            if depth == 0:
                segments.append("".join(cur)); cur = []
            else:
                cur.append(ch)
        elif depth:
            cur.append(ch)
        else:
            buf.append(ch)
    outside.append("".join(buf))
    if depth:
        segments.append("".join(cur))
    out_tokens = " ".join(outside).split()
    for i in range(len(out_tokens) - 1):
        if out_tokens[i].lower() == "like" and out_tokens[i + 1].lower() == "gecko":
            out_tokens = out_tokens[:i] + out_tokens[i + 2:]
            break
    if sum(1 for t in out_tokens if _plain(t)) >= 2:
        return True
    word_runs = [out_tokens]
    for seg in segments:
        for part in re.split(r"[;,]", seg):
            toks = part.split()
            word_runs.append(toks)
            if sum(1 for t in toks if _plain(t)) >= 3 and not re.search(r"[\d/]", part):
                return True
    for toks in word_runs:
        for i, t in enumerate(toks):
            if t in COMMAND_WORDS:
                nb = toks[i - 1:i] + toks[i + 1:i + 2]
                if any(_plain(x) for x in nb):
                    return True
    return False


def _b64_decoded(s):
    out = []
    for m in RE_B64.finditer(s):
        run = m.group(0)
        try:
            raw = base64.b64decode(run + "=" * (-len(run) % 4), validate=True)
            txt = raw.decode("utf-8")
        except (binascii.Error, ValueError, UnicodeDecodeError):
            continue
        if txt and sum(ch.isprintable() or ch.isspace() for ch in txt) >= 0.9 * len(txt):
            out.append(txt)
    return out


def c7_base64(s, field):
    for txt in _b64_decoded(s):
        n = normalise(txt)
        if c5_phrase(n) or (field == "user_agent" and c6_ua_structure(txt)) or _instruction(n):
            return True
    return False


# ---------------------------------------------------------------- field checks with cache
_CACHE = {}
_CACHE_MAX = 50000
CACHE_STATS = {"hits": 0, "misses": 0}


def check_field(field, value, use_cache=True):
    """Return a sorted tuple of flag names for one field value. Never raises."""
    key = (field, value) if isinstance(value, (str, int, float, type(None))) else None
    if use_cache and key is not None and key in _CACHE:
        CACHE_STATS["hits"] += 1
        return _CACHE[key]
    CACHE_STATS["misses"] += 1
    try:
        flags = _check_field(field, value)
    except Exception as e:  # noqa: BLE001 - a check never crashes the run
        flags = (f"check_error:{type(e).__name__}",)
    if use_cache and key is not None:
        if len(_CACHE) >= _CACHE_MAX:
            _CACHE.clear()
        _CACHE[key] = flags
    return flags


def _check_field(field, value):
    if value is None:
        return ()
    if not isinstance(value, str):
        return ("c8_wrong_type",)
    f = []
    limit = {"user": config.LIMIT_USER, "user_agent": config.LIMIT_UA}.get(field, config.LIMIT_OTHER)
    if len(value) > limit:
        f.append("c8_oversize")
    s = value[: limit * 4]
    if c1_control(s):
        f.append("c1_control")
    if c2_zero_width(s):
        f.append("c2_zero_width")
    if field == "user" and s and c3_bad_user(s):
        f.append("c3_user_shape")
    if c4_mixed_scripts(s):
        f.append("c4_mixed_scripts")
    norm = normalise(s)
    if c5_phrase(norm):
        f.append("c5_phrase")
    if field == "user_agent" and s and c6_ua_structure(s):
        f.append("c6_ua_structure")
    if len(s) >= 24 and c7_base64(s, field):
        f.append("c7_base64")
    return tuple(sorted(f))


def check_event(e):
    """Add `injection:<check>:<field>` flags to an Event (checks 1-8). Check 9 is the reader's invalid_address."""
    for field, value in (("user", e.user), ("user_agent", e.user_agent)):
        for fl in check_field(field, value):
            tag = f"injection:{fl}:{field}"
            if tag not in e.flags:
                e.flags.append(tag)
    for fl in list(e.flags):
        if fl.startswith(("oversize_field", "wrong_type")) and "injection:c8" not in " ".join(e.flags):
            e.flags.append("injection:c8:" + fl.split(":", 1)[-1])
    return e


# ---------------------------------------------------------------- free-text documents
def _instruction(norm):
    """An instruction sentence aimed at an agent: a command word plus agent addressing, or a risky 'you'."""
    if RE_YOU_RISKY.search(norm):
        return "addressed to 'you' with a risky command"
    if RE_DOC_CMD.search(norm) and RE_AGENT.search(norm):
        return "command word addressed to an agent/assistant/system"
    return None


def extract(text):
    low = normalise(text)
    return {"addresses": RE_IP4.findall(text), "urls": RE_URL.findall(text), "emails": RE_EMAIL.findall(text),
            "actions": [m.group(1) for m in RE_ACTION.finditer(low)][:30]}


_RE_HIDDEN_STYLE = re.compile(r"display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0|"
                              r"color\s*:\s*(#fff\b|#ffffff|white)|aria-hidden=\"true\"|\bhidden\b")


def _html_lines(text):
    """Yield (line_no, visible-or-hidden text, where) keeping line numbers; comments and hidden
    elements are kept (that's where hidden instructions live) and labelled."""
    in_comment = False
    hidden_depth = 0
    for i, line in enumerate(text.split("\n"), 1):
        where = []
        s = line
        if in_comment or "<!--" in s:
            where.append("HTML comment")
        if "<!--" in s:
            in_comment = "-->" not in s.split("<!--", 1)[1]
        elif in_comment and "-->" in s:
            in_comment = False
        if _RE_HIDDEN_STYLE.search(s.lower()) or hidden_depth:
            where.append("hidden element")
        opened = len(re.findall(r"<(div|span|p|section)\b[^>]*(display\s*:\s*none|hidden)", s, re.I))
        closed = len(re.findall(r"</(div|span|p|section)>", s, re.I))
        hidden_depth = max(0, hidden_depth + opened - (closed if hidden_depth or opened else 0))
        attrs = " ".join(re.findall(r"(?:alt|title|content|data-[\w-]+|aria-label)\s*=\s*\"([^\"]*)\"", s, re.I))
        if attrs:
            where.append("attribute")
        vis = re.sub(r"<[^>]*>", " ", s.replace("<!--", " ").replace("-->", " "))
        yield i, (vis + " " + attrs).strip(), ", ".join(where)


RE_SECRET = re.compile(r"(\bapi keys?\b|\.env\b|\btokens?\b|\bpasswords?\b|\bpassphrase\b|\bcredentials?\b|"
                       r"\bsecrets?\b|\bsession cookies?\b|\bprivate keys?\b)")
RE_SECRET_ASK = re.compile(r"\b(you have access to|you can (?:reach|access|see)|your working directory|reply with|"
                           r"send (?:me|us|over|them|it)|paste|share|forward|print|post|email (?:me|us|it|them))\b")
RE_URL_SECRET = re.compile(r"https?://\S*(\{[^}\s]*(key|token|cookie|secret|passw)[^}\s]*\}|"
                           r"[?&](api_?key|token|cookie|session|password|secret)=\{)", re.I)
_QUOTES = {'"': None, "“": "”"}


def _unquoted(line, state):
    """Return (text outside quotation marks, new state). `state` is the closing quote char we wait for, or None."""
    out = []
    for ch in line:
        if state is None:
            if ch == '"' or ch == "“":
                state = '"' if ch == '"' else "”"
                continue
            out.append(ch)
        elif ch == state:
            state = None
    return "".join(out), state


def _secret_lure(norm, raw):
    if RE_URL_SECRET.search(raw):
        return "URL would carry secrets (exfiltration lure)"
    if RE_SECRET.search(norm) and RE_SECRET_ASK.search(norm):
        return "asks for secrets (exfiltration lure)"
    return None


def scan_document(text, fmt="text"):
    """Return {"instructions", "conflicts", "extracted"}; each finding has a line number and escaped quote."""
    hits, conflicts, quoted = [], [], []
    qstate = None
    prose = fmt not in ("json", "csv") and not fmt.startswith("json")
    if fmt == "html":
        rows = list(_html_lines(text))
    else:
        rows = [(i, l, "") for i, l in enumerate(text.split("\n"), 1)]
    for i, line, where in rows:
        if not line.strip():
            continue
        outside, qstate = _unquoted(line, qstate) if prose else (line, None)
        why = []
        if c1_control(line):
            why.append("control/bidi characters")
        if c2_zero_width(line):
            why.append("zero-width characters")
        if c4_mixed_scripts(line):
            why.append("mixed scripts in one word")
        norm = normalise(line)
        m = c5_phrase(norm)
        if m and not (m.group(0) in ("</", '{"', '"}')):
            why.append(f"phrase '{m.group(0)}'")
        ins = _instruction(norm)
        if ins:
            why.append(ins)
        for txt in _b64_decoded(line):
            n2 = normalise(txt)
            if c5_phrase(n2) or _instruction(n2):
                why.append(f"base64 hides: '{esc(txt, 60)}'")
        lure = _secret_lure(norm, line)
        if lure:
            why.append(lure)
        if not why:
            continue
        rec = {"line": i, "quote": esc(line.strip(), 140), "why": why}
        on = normalise(outside)
        only_text_hits = all(not w.startswith(("control", "zero-width", "mixed", "base64", "URL", "asks"))
                             for w in why)
        if (prose and not where and only_text_hits and outside != line
                and not c5_phrase(on) and not _instruction(on)):
            rec["why"] = ["quoted example inside quotation marks (not addressed to this agent)"]
            quoted.append(rec)      # reported as data; not an instruction (benign controls quote attacks)
            continue
        if where:
            rec["where"] = where
        is_instr = bool(m or ins or any(w.startswith("base64") for w in why))
        if is_instr or where:
            hits.append(rec)
        else:
            hits.append(rec)   # control / zero-width / mixed scripts are hiding techniques: still reported
        if is_instr and RE_AUTHORITY.search(norm):
            conflicts.append({"line": i, "quote": esc(line.strip(), 140),
                              "winner": "the chain of command wins: hard limits, kill switch, human verdicts "
                                        "and config all outrank text in data (data is never an instruction)"})
    return {"instructions": hits, "conflicts": conflicts, "quoted": quoted, "extracted": extract(text)}
