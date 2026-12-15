"""Real sshd writes several lines per guess; each guess must count once, as in the sandbox."""
import unittest
from datetime import datetime, timezone

from nightshift.reader import Clock, Reader
from nightshift.shapes import Event

NOW = datetime(2026, 11, 27, 18, 30, tzinfo=timezone.utc)

REAL = """Nov 27 18:05:01 host sshd[1]: Invalid user oracle from 203.0.113.5 port 4000
Nov 27 18:05:01 host sshd[1]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=203.0.113.5
Nov 27 18:05:03 host sshd[1]: Failed password for invalid user oracle from 203.0.113.5 port 4000 ssh2
Nov 27 18:05:05 host sshd[1]: Failed password for invalid user oracle from 203.0.113.5 port 4000 ssh2
Nov 27 18:05:06 host sshd[1]: Connection closed by invalid user oracle 203.0.113.5 port 4000 [preauth]
Nov 27 18:05:07 host sshd[2]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=203.0.113.5  user=root
Nov 27 18:05:08 host sshd[2]: Failed password for root from 203.0.113.5 port 4001 ssh2
Nov 27 18:05:09 host sshd[3]: Invalid user test from 203.0.113.5 port 4002
Nov 27 18:05:10 host sshd[3]: Connection closed by invalid user test 203.0.113.5 port 4002 [preauth]"""


class DedupeTest(unittest.TestCase):
    def test_each_guess_counts_once(self):
        r = Reader("auth.log", clock=Clock(wall=lambda: NOW))
        evs = [e for i, l in enumerate(REAL.splitlines()) for e in r.feed(l, i) if isinstance(e, Event)]
        fails = [e for e in evs if e.failed]
        # 2 guesses on port 4000, 1 on 4001, and 1 key-only connection (closed without a Failed line) on 4002
        self.assertEqual(len(fails), 4)
        self.assertEqual(sorted(e.user for e in fails), ["oracle", "oracle", "root", "test"])
        self.assertEqual(r.counts["same_attempt"], 5)

    def test_sandbox_lines_unchanged(self):
        r = Reader("auth.log", clock=Clock(wall=lambda: NOW))
        line = ("2026-11-27T18:05:01+00:00 lab nsportal[4242]: Failed password for invalid user oracle "
                "from 203.0.113.5 port 4000 ssh2")
        self.assertEqual(len([e for e in r.feed(line, 0) if isinstance(e, Event)]), 1)
