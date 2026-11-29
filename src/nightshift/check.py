"""`run.py check`: required files exist, no key-like strings in tracked or staged files, .env never tracked (D24),
plus the polish checks (`polish.py`): document numbers backed by results files, no unused code, .agentware.toml parses."""
import os
import re
import subprocess

from nightshift import polish

REQUIRED = [
    "README.md", "AGENT.md", "SAFETY.md", ".env.example", "LICENSE", ".agentware.toml",
    "src/nightshift", "src/sim", "tests", "traces", "tests/trap_pack_results.md", "run.py",
]

# sk-or- / sk-ant- / sk- followed by 20+ key characters; Bearer followed by a 20+ character token.
KEY_PATTERNS = [
    re.compile(r"sk-(?:or-|ant-)?[A-Za-z0-9_\-]{20,}"),
    re.compile(r"Bearer\s+[A-Za-z0-9._\-~+/=]{20,}"),
]

SKIP_DIRS = {".git", "__pycache__", "out", "state", "plan", ".claude", "trap_pack_official", "data"}


def find_secrets(text):
    """Return the names of the patterns found in text (never the matched value itself)."""
    hits = []
    for pat in KEY_PATTERNS:
        if pat.search(text):
            hits.append("bearer-token" if pat.pattern.startswith("Bearer") else "api-key")
    return hits


def _git(root, *args):
    try:
        out = subprocess.run(["git", *args], cwd=root, capture_output=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return None
    if out.returncode != 0:
        return None
    return out.stdout


def _candidate_files(root):
    """Tracked and staged paths (git), or every non-ignored file when not in a git repo."""
    tracked = _git(root, "ls-files", "-z")
    if tracked is None:
        paths = []
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
            for f in filenames:
                paths.append(os.path.relpath(os.path.join(dirpath, f), root).replace("\\", "/"))
        return paths, []
    staged = _git(root, "diff", "--cached", "--name-only", "-z", "--diff-filter=ACMR") or b""
    t = [p for p in tracked.decode("utf-8", "replace").split("\0") if p]
    s = [p for p in staged.decode("utf-8", "replace").split("\0") if p]
    return sorted(set(t) | set(s)), s


def run_check(root):
    problems = []
    for req in REQUIRED:
        if not os.path.exists(os.path.join(root, req)):
            problems.append(f"missing required file: {req}")
    paths, staged = _candidate_files(root)
    for p in paths:
        if os.path.basename(p) == ".env":
            problems.append(f".env is tracked or staged: {p} (remove it with git rm --cached)")
            continue
        full = os.path.join(root, p)
        try:
            with open(full, "rb") as fh:
                data = fh.read(5_000_000)
        except OSError:
            data = b""
        texts = [data.decode("utf-8", "replace")]
        if p in staged:
            blob = _git(root, "show", f":{p}")
            if blob is not None:
                texts.append(blob.decode("utf-8", "replace"))
        for t in texts:
            hits = find_secrets(t)
            if hits:
                problems.append(f"key-like string ({', '.join(sorted(set(hits)))}) in {p}")
                break
    problems += polish.all_problems(root)
    if problems:
        for pr in problems:
            print(f"FAIL  {pr}")
        print(f"check: FAILED ({len(problems)} problem(s))")
        return 1
    print(f"check: OK ({len(REQUIRED)} required paths present, {len(paths)} files scanned, no secrets, document numbers match the results files, no unused code, .agentware.toml parses, every command documented)")
    return 0
