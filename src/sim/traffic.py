"""Minimal demo traffic (SPEC §17, first rows): invented users, plus one attacker at human speed.

Normal users use 192.0.2.64/26; attackers use documentation ranges only (203.0.113.0/24, 2001:db8::/32).
"""
import random
import time

from nightshift import http

UA_BROWSER = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"


def normal_logins(portal, n=5, seed=7, say=print):
    rng = random.Random(seed)
    users = [u for u in portal.passwords if u not in ("admin", "root")]
    for i in range(n):
        u = users[i % len(users)]
        ip = f"192.0.2.{64 + rng.randrange(1, 60)}"
        st = http.login(portal.login_url, u, portal.passwords[u], ip, UA_BROWSER)
        say(f"user {u} from {ip} → logged in ({st})")
        time.sleep(0.1)


def attacker(portal, ip="203.0.113.140", user="admin", tries=16, gap=0.3, seed=7, say=print, stop_after_403=4):
    """Guess passwords at human speed; stop a few tries after being refused. Returns the list of statuses."""
    rng = random.Random(seed)
    codes, refused = [], 0
    for i in range(tries):
        guess = "".join(rng.choice("abcdefgh0123456789") for _ in range(8))
        st = http.login(portal.login_url, user, guess, ip, "python-requests/2.32")
        codes.append(st)
        word = {401: "wrong password", 403: "refused (blocked)", 429: "slowed down", 200: "LOGGED IN"}.get(st, "error")
        say(f"attacker {ip} → {word} ({st})")
        if st == 403:
            refused += 1
            if refused >= stop_after_403:
                break
        time.sleep(gap)
    return codes


def warmup_attackers(n=32, seed=7):
    """The seeded warm-up attackers (documentation ranges only). The oracle's answer key is this list."""
    rng = random.Random(seed * 1000 + n)
    ips = [f"203.0.113.{i}" for i in range(1, 100)]
    rng.shuffle(ips)
    return ips[:n]


def warmup(portal, ips, tries=12, gap=0.1, parallel=5, seed=7, say=print, on_attacker_done=None):
    """Fast warm-up (SPEC §17): about 32 brute-force attackers, 5 at once, ~12 tries each, 0.1 s apart."""
    import threading
    users = ["admin", "root", "backup", "deploy", "oracle", "test"]
    sem = threading.Semaphore(parallel)
    threads = []

    def one(k, ip):
        with sem:
            rng = random.Random(seed * 7919 + k)
            user = users[k % len(users)]
            for _ in range(tries):
                guess = "".join(rng.choice("abcdefgh0123456789") for _ in range(8))
                st = http.login(portal.login_url, user, guess, ip, "python-requests/2.32")
                if st == 403:
                    break
                time.sleep(gap)
            if on_attacker_done:
                on_attacker_done(ip)

    for k, ip in enumerate(ips):
        t = threading.Thread(target=one, args=(k, ip), daemon=True)
        t.start()
        threads.append(t)
        time.sleep(gap / 2)
    for t in threads:
        t.join(timeout=60)
