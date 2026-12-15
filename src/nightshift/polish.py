"""Polish checks run by `run.py check` (12_POLISH G, H, I; SPEC §20): every measured number in the documents is backed by a
results file, no unused imports or unused private functions in the code, and `.agentware.toml` parses.

Standard library only (`ast`, `re`, `tomllib`). Each function returns a list of plain-language problems.
"""
import ast
import os
import re
import tomllib

DOCS = ["README.md", "AGENT.md", "SAFETY.md", ".agentware.toml"]
EVIDENCE = ["tests/PROOF.md", "tests/trap_pack_results.md", "tests/trap_pack_live_results.md", "tests/hostile_results.md",
            "data/real/REPORT_CARD.md", "src/nightshift/config.py"]
CODE_DIRS = ["src/nightshift", "src/sim"]

# A "measured" number: a decimal (0.027, 71.5, $0.0043), a percentage (41%), or an "N / N" or "N of N" pair.
_NUM = re.compile(r"(?<![\w.])\$?(\d+(?:,\d{3})*\.\d+|\d+(?:\.\d+)?%|\d+ ?/ ?\d+|\d+ of \d+)(?![\w])")
_SKIP_LINE = re.compile(r"https?://|CC BY|Python 3\.1\d|\bv\d|\d{4}-\d\d-\d\d")


def _read(root, rel):
    try:
        with open(os.path.join(root, rel), encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return ""


def _norm(n):
    return n.replace("$", "").replace(",", "").replace(" ", "")


def number_problems(root):
    """Every measured-looking number in the documents must appear in a results file (L15)."""
    evidence = " ".join(_read(root, e) for e in EVIDENCE)
    known = {_norm(m) for m in _NUM.findall(evidence)}
    known |= {_norm(m) for m in re.findall(r"\d+(?:,\d{3})*(?:\.\d+)?", evidence)}
    problems = []
    for doc in DOCS:
        for i, line in enumerate(_read(root, doc).splitlines(), 1):
            if _SKIP_LINE.search(line):
                continue
            for m in _NUM.findall(line):
                n = _norm(m)
                parts = re.split(r"/|of", n)
                if n.endswith("%"):
                    v = float(n[:-1]) / 100
                    parts = [n, f"{v:g}", f"{v:.2f}"]
                    if any(p in known for p in parts):
                        continue
                if n in known or all(p and p in known for p in parts):
                    continue
                problems.append(f"{doc}:{i}: the number {m!r} is in no results file (tests/PROOF.md or the others)")
    return problems


def _names_used(tree):
    used = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            used.add(node.id)
        elif isinstance(node, ast.Attribute):
            base = node
            while isinstance(base, ast.Attribute):
                base = base.value
            if isinstance(base, ast.Name):
                used.add(base.id)
    return used


def code_problems(root):
    """Unused imports per module, and private top-level functions that nothing anywhere calls."""
    problems, trees = [], {}
    for d in CODE_DIRS:
        folder = os.path.join(root, d)
        if not os.path.isdir(folder):
            continue
        for f in sorted(os.listdir(folder)):
            if f.endswith(".py"):
                rel = f"{d}/{f}"
                try:
                    trees[rel] = ast.parse(_read(root, rel))
                except SyntaxError as e:
                    problems.append(f"{rel}: does not parse ({e.msg}, line {e.lineno})")
    all_text = " ".join(_read(root, rel) for rel in trees) + " " + " ".join(
        _read(root, f"tests/{f}") for f in (os.listdir(os.path.join(root, "tests"))
                                           if os.path.isdir(os.path.join(root, "tests")) else [])
        if f.endswith(".py"))
    for rel, tree in trees.items():
        if rel.endswith("__init__.py"):
            continue
        used = _names_used(tree)
        text = _read(root, rel)
        for node in tree.body:
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                for a in node.names:
                    name = (a.asname or a.name).split(".")[0]
                    if name != "*" and name not in used and f"{name}." not in text.replace(f"import {name}", ""):
                        problems.append(f"{rel}:{node.lineno}: unused import {name}")
            elif isinstance(node, ast.FunctionDef) and node.name.startswith("_") and not node.name.startswith("__"):
                if len(re.findall(rf"\b{re.escape(node.name)}\b", all_text)) < 2:
                    problems.append(f"{rel}:{node.lineno}: function {node.name} is never used")
    return problems


def toml_problems(root):
    """`.agentware.toml` must parse with tomllib and name the track, the project and the run command."""
    text = _read(root, ".agentware.toml")
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as e:
        return [f".agentware.toml does not parse: {e}"]
    if text.strip():
        missing = [k for k in ("track", "name", "pitch", "repo", "run") if not data.get(k)]
        if missing:
            return [f".agentware.toml is missing {', '.join(missing)}"]
    return []


def command_problems(root, commands):
    """12_POLISH J: every `run.py X` in the documents is a real command, and the README names every command."""
    docs = " ".join(_read(root, d) for d in DOCS + ["traces/README.md"])
    used = set(re.findall(r"run\.py ([a-z][a-z-]*)", docs))
    used |= set(re.findall(r"`([a-z][a-z-]*)`", _read(root, "README.md")))
    problems = [f"documents name `run.py {c}`, which is not a command" for c in
                sorted(set(re.findall(r"run\.py ([a-z][a-z-]*)", docs)) - set(commands) - {"help"})]
    problems += [f"README.md never names the command `{c}`" for c in sorted(set(commands) - used)]
    return problems if _read(root, "README.md").strip() else []


def all_problems(root):
    from nightshift.cli import COMMANDS
    return (number_problems(root) + code_problems(root) + toml_problems(root)
            + command_problems(root, COMMANDS))
