"""DOM-01 (the trust engine holds no login code), TL-01 (timeline matches the trace exactly), BLK-01 (exports)."""
import ast
import ipaddress
import json
import os
import re
import tempfile
import unittest
from datetime import datetime, timezone

from nightshift import addr, reallog, timeline

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ENGINE = ("trust", "gate", "killswitch", "trace")          # `autonomy` in SPEC §1 is trust.py
LOGIN_MODULES = {"reader", "builder", "rules", "skeptic", "portal", "actuator", "queue", "report", "sim", "http",
                 "reallog", "analyst", "shapes", "checks", "hostile", "trap", "demo", "serve"}
LOGIN_WORDS = re.compile(r"password|passwd|sshd|\bssh|http|login|logged|username|\busers?\b|nsportal|"
                         r"auth\.log|credential|probe|invalid_user", re.I)


def _texts(node):
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        yield node.value
    for attr in ("id", "attr", "name", "arg"):
        v = getattr(node, attr, None)
        if isinstance(v, str):
            yield v


class DomainTest(unittest.TestCase):
    def test_dom01_trust_engine_has_no_login_code(self):
        for name in ENGINE:
            with open(os.path.join(ROOT, "src", "nightshift", name + ".py"), encoding="utf-8") as fh:
                src = fh.read()
            for node in ast.walk(ast.parse(src)):
                mods = []
                if isinstance(node, ast.Import):
                    mods = [a.name for a in node.names]
                elif isinstance(node, ast.ImportFrom):
                    mods = [node.module or ""] + [f"{node.module}.{a.name}" for a in node.names]
                for m in mods:
                    self.assertFalse(set(m.split(".")) & LOGIN_MODULES, f"{name}.py imports {m}")
                for text in _texts(node):
                    self.assertIsNone(LOGIN_WORDS.search(text), f"{name}.py: login word in {text[:80]!r}")
            for i, line in enumerate(src.splitlines(), 1):       # comments too
                if "#" in line:
                    self.assertIsNone(LOGIN_WORDS.search(line.split("#", 1)[1]), f"{name}.py:{i} comment")


class TimelineTest(unittest.TestCase):
    def test_tl01_timeline_matches_committed_demo_trace(self):
        path = timeline.find_trace(ROOT, "demo")
        with open(path, encoding="utf-8") as fh:
            rows = [json.loads(line) for line in fh if line.strip()]
        out = []
        self.assertEqual(timeline.cmd_timeline(ROOT, ["demo"], say=out.append), 0)
        heads = [line for line in out if line.startswith("[")]
        self.assertEqual(len(heads), len(rows))                               # nothing missing, nothing invented
        self.assertEqual([int(re.search(r"#(\d+) ", h).group(1)) for h in heads], [r["seq"] for r in rows])
        tools = [line.strip() for line in out if line.strip().startswith("tool ")]
        want = [tc for r in rows for tc in r.get("tool_calls") or []]
        self.assertEqual(len(tools), len(want))
        for line, tc in zip(tools, want):                                    # same order, same results
            self.assertTrue(line.startswith(f"tool  {tc['tool']} "), line)
            self.assertIn(f"-> {tc['result']} ", line)
        self.assertTrue(any("cancelled_by_kill_switch" in t for t in tools))  # cancelled calls included
        finals = [line.strip() for line in out if line.strip().startswith("=> ")]
        self.assertEqual([f.split()[1].lower() for f in finals],
                         [r["final_action"] for r in rows if "final_action" in r])

    def test_timeline_range_and_bad_args(self):
        out = []
        rows = timeline.read_trace(timeline.find_trace(ROOT, "demo"))
        t = rows[10]["ts"][11:19]
        self.assertEqual(timeline.cmd_timeline(ROOT, ["demo", "--from", t, "--to", t], say=out.append), 0)
        self.assertTrue(all(h[1:9] == t for h in out if h.startswith("[")))
        self.assertEqual(timeline.cmd_timeline(ROOT, [], say=out.append), 2)
        self.assertEqual(timeline.cmd_timeline(ROOT, ["no-such-run"], say=out.append), 2)
        self.assertEqual(timeline.cmd_timeline(ROOT, ["demo", "--bogus"], say=out.append), 2)

    def test_timeline_escapes_hostile_values(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = os.path.join(tmp, "trace.jsonl")
            with open(p, "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"seq": 1, "ts": "2026-11-29T18:00:00.000Z", "type": "x\n[00:00] #9 SAW fake",
                                     "final_action": "escalate", "source": "1.2.3.4\r\nforged"}) + "\n")
            out = []
            self.assertEqual(timeline.cmd_timeline(tmp, [p], say=out.append), 0)
            self.assertFalse([line for line in out if "\n" in line or "\r" in line])
            self.assertEqual(len([line for line in out if line.startswith("[")]), 1)


class ExportTest(unittest.TestCase):
    def test_blk01_exports_parse_and_list_no_protected_or_shared(self):
        until = datetime(2026, 11, 29, 20, 0, tzinfo=timezone.utc)
        recs = [{"would_do": "block", "source": s, "ttl_s": 600, "type": "brute_force",
                 "saw": {"window": [None, until.isoformat()]}, "reasons": ["x"]}
                for s in ("203.0.113.9", "2001:db8:7::5", "192.0.2.5", "::ffff:192.0.2.5", "198.51.100.20")]
        with tempfile.TemporaryDirectory() as tmp:
            body = {}
            for p in reallog.write_exports(tmp, reallog.recommended(recs)):
                with open(p, encoding="utf-8") as fh:
                    body[os.path.basename(p)] = fh.read().splitlines()
            listed = set()
            for lines in body.values():
                self.assertTrue(lines[0].startswith("# Generated by Night Shift; review before applying"))
                for line in lines:
                    for tok in re.findall(r"[0-9a-fA-F:.]{7,}", line):
                        try:
                            listed.add(str(ipaddress.ip_address(tok)))
                        except ValueError:
                            pass
            self.assertEqual(listed, {"203.0.113.9", "2001:db8:7::5"})
            self.assertFalse([a for a in listed if addr.is_protected(a) or addr.is_shared(a)])
            ufw = [line for line in body["ufw.rules"] if not line.startswith("#")]
            self.assertTrue(ufw and all(re.fullmatch(r"ufw deny from \S+ to any  # expires .+ UTC", x) for x in ufw))
            ips = [line for line in body["ipset.restore"] if not line.startswith("#")]
            self.assertTrue(all(re.fullmatch(r"(create nightshift6? hash:ip family inet6? timeout \d+ -exist|"
                                             r"add nightshift6? \S+ timeout \d+ -exist)", x) for x in ips), ips)
            jail = body["fail2ban-jail.local"]
            self.assertIn("[sshd]", jail)
            for line in jail:
                self.assertTrue(line == "" or line.startswith(("#", "[")) or re.fullmatch(r"\w+ = \S+", line), line)
            flt = body["fail2ban-filter.conf"]
            self.assertIn("[Definition]", flt)
            for line in flt:
                if line.startswith("failregex"):
                    re.compile(line.split("=", 1)[1].strip().replace("<HOST>", r"\S+"))
        with open(os.path.join(ROOT, "src", "nightshift", "reallog.py"), encoding="utf-8") as fh:
            self.assertNotRegex(fh.read(), r"subprocess|os\.system|os\.popen")       # never executed


if __name__ == "__main__":
    unittest.main()
