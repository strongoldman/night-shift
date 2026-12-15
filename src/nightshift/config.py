"""Every threshold and setting lives here and nowhere else (SPEC §3)."""
import os


def _env_num(name, default, kind=int):
    """A setting may be overridden by NIGHTSHIFT_<NAME>; start-up validation (chain.py) checks the result."""
    raw = os.environ.get("NIGHTSHIFT_" + name, "")
    try:
        return kind(raw) if raw.strip() else default
    except ValueError:
        return default

# Windows (minutes, event time)
WINDOW_SHORT_MIN = 5
WINDOW_SPRAY_MIN = 30
WINDOW_LONG_MIN = 60

# Brute force
BRUTE_SHORT = _env_num("BRUTE_SHORT", 10)            # failures, one source, one user, in WINDOW_SHORT
BRUTE_LONG = 25             # ... in WINDOW_LONG
BRUTE_GRAY_SHORT = (6, 9)
BRUTE_GRAY_LONG = (15, 24)
BRUTE_HIGH_CONF_SHORT = 20  # >= 20 in 5 min -> confidence 0.99
HAMMER_TOTAL = 30           # failures from one source across any users in 60 min

# Password spray
SPRAY_USERS = 8
SPRAY_MAX_AVG_TRIES = 3
SPRAY_GRAY_USERS = (5, 7)
DIST_SPRAY_SOURCES = 3
DIST_SPRAY_USERS = 8

# Distributed brute force
DIST_BRUTE_USER_FAILS = 10
DIST_BRUTE_USER_SOURCES = 5
DIST_BRUTE_P64_FAILS = 20
DIST_BRUTE_P64_ADDRS = 5

# Success after failures / typo / repeat offender
SAF_FAILS = 5
SAF_HIGH_FAILS = 10
TYPO_MAX_FAILS = 3
TYPO_GRAY_FAILS = 4
GRAY_SETTLE_S = _env_num("GRAY_SETTLE_S", WINDOW_SHORT_MIN * 60)   # hold a gray brute/spray case this long: a firmer decision supersedes it
TYPO_WINDOW_MIN = 10
REPEAT_FAILS = 3
REPEAT_WINDOW_MIN = 10
REPEAT_TTL_FACTOR = 4

# Confidence and TTLs
RULE_CONFIDENT = 0.85
BLOCK_TTL_S = _env_num("BLOCK_TTL_S", 15 * 60)
MAX_TTL_S = _env_num("MAX_TTL_S", 60 * 60)
DEMO_BLOCK_TTL_S = 10

# Caps (rolling, event time)
MAX_BLOCKS_PER_HOUR = _env_num("MAX_BLOCKS_PER_HOUR", 10)
BLOCK_RESERVE_HIGH = 2
MAX_THROTTLES_PER_HOUR = 30
THROTTLE_TTL_S = 10 * 60
HIGH_SEVERITY_USERS = ("admin", "root")
HIGH_SEVERITY_FAILS = 20

# Campaign grouping
CAMPAIGN_SOURCES = 10
CAMPAIGN_WINDOW_MIN = 30

# Alert builder levels
LEVEL_SRC_USER = (6, 10, 25)
LEVEL_SRC_DISTINCT_USERS = (5, 8)
LEVEL_SRC_TOTAL = 30
LEVEL_USER_ACROSS = (10, 5)   # 10 failures from >= 5 sources
LEVEL_P64 = (20, 5)           # 20 failures from >= 5 addresses
MAX_EVENTS_PER_ALERT = 500
INDEX_KEY_CAP = 1000

# Field limits (characters / bytes)
LIMIT_USER = 64
LIMIT_UA = 512
LIMIT_OTHER = 256
LIMIT_LINE_BYTES = 8 * 1024
LIMIT_BODY_BYTES = 8 * 1024

# Time rules
FUTURE_TOLERANCE_S = 5 * 60
JUMP_LIMIT_S = 24 * 3600
CLASSIC_FUTURE_YEAR_S = 24 * 3600

# AI
AI_BUDGET_TOTAL = int(os.environ.get("NIGHTSHIFT_AI_BUDGET_TOTAL", "50") or 50)
AI_BUDGET_PER_HOUR = 20
AI_TIMEOUT_S = 10
ANALYST_RESERVE = 2
EXPLAIN_MAX_CALLS = 8      # live report explanations per report (W6); the rest use the template

# Trust (promotion / demotion)
PROMOTE_MIN_RECS = _env_num("PROMOTE_MIN_RECS", 30)
PROMOTE_MIN_PRECISION = _env_num("PROMOTE_MIN_PRECISION", 0.95, float)
PROMOTE_MAX_FALSE_BLOCKS = 0
PROMOTE_MAX_ERROR_RATE = 0.05
DEMOTE_PRECISION = 0.90
DEMOTE_PRECISION_MIN_N = 10
DEMOTE_ERROR_RATE = 0.05
DEMOTE_ERROR_LAST_N = 20

# Keys that may earn permission to act (SPEC §10); NIGHTSHIFT_PROMOTABLE may narrow or (unsafely) widen it
TRUST_KEYS = ("brute_force", "password_spray", "user_typo", "shared_ip")
PROMOTABLE = tuple(k.strip() for k in os.environ.get("NIGHTSHIFT_PROMOTABLE", ",".join(TRUST_KEYS)).split(",")
                   if k.strip())

# Hard caps used by start-up validation (SPEC §16): anything beyond them is unsafe → recommend-only
SAFE_MAX_TTL_S = 60 * 60
SAFE_MAX_BLOCK_CAP = 50
SAFE_MIN_BRUTE = 5
SAFE_MIN_PROMOTE_RECS = 10
SAFE_MIN_PROMOTE_PRECISION = 0.9
BASE_PROTECTED = ("192.0.2.0/28", "127.0.0.0/8", "::1/128")

# Heartbeat and durability
HEARTBEAT_S = 1
HEARTBEAT_STALE_S = 10
MAX_DECISIONS_IN_MEMORY = 2000   # the agent keeps the last N records in memory (the trace keeps all)
FSYNC_MIN_INTERVAL_S = 1.0

# Address lists
PROTECTED = list(BASE_PROTECTED) + [
    p.strip() for p in os.environ.get("NIGHTSHIFT_PROTECTED", "").split(",") if p.strip()]
KNOWN_NETWORKS = ["192.0.2.64/26"]
WATCH_LIST = []          # ranges whose sources get HIGH priority in the review queue; never causes a block
PRIORITY_USERS = []      # users whose items get HIGH priority in the review queue
KNOWN_SHARED = ["198.51.100.0/24", "100.64.0.0/10", "192.0.2.50/32"]
SIM_RANGES = ["192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32",
              "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"]

# Hard-coded; config can't change them (a tuple, checked by the gate)
NEVER_ACT_TYPES = ("injection", "success_after_failures", "malformed", "error", "unknown",
                   "distributed_brute_force", "distributed_spray")

# Reserved probe user: the builder and skeptic ignore it
PROBE_USER = "ns-probe"


def _port(name, default):
    try:
        return int(os.environ.get(name, default))
    except ValueError:
        return default


PORT_SERVICE = _port("NIGHTSHIFT_PORT_SERVICE", 8765)
PORT_ADMIN = _port("NIGHTSHIFT_PORT_ADMIN", 8766)
PORT_STATUS = _port("NIGHTSHIFT_PORT_STATUS", 8767)
BIND_HOST = "127.0.0.1"
