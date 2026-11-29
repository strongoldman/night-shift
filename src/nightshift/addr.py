"""Canonical addresses (L4): ::ffff: mapping, brackets, zone ids, /64 prefixes, range membership (SPEC §11)."""
import ipaddress
from functools import lru_cache


@lru_cache(maxsize=65536)
def canonical(text):
    """Return the canonical address text, or None if it isn't a valid address."""
    if not isinstance(text, str):
        return None
    s = text.strip()
    if not s or len(s) > 64:
        return None
    if s.startswith("[") and "]" in s:
        s = s[1:s.index("]")]
    if "%" in s:
        s = s.split("%", 1)[0]
    try:
        ip = ipaddress.ip_address(s)
    except ValueError:
        return None
    if ip.version == 6 and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return str(ip)


def prefix64(text):
    """The /64 prefix of an IPv6 address, or None for IPv4 / invalid."""
    c = canonical(text)
    if c is None or ":" not in c:
        return None
    return str(ipaddress.ip_network(c + "/64", strict=False))


@lru_cache(maxsize=256)
def _nets(ranges):
    return tuple(ipaddress.ip_network(r, strict=False) for r in ranges)


def in_ranges(text, ranges):
    """True if the address (in any written form) is inside any of the ranges."""
    c = canonical(text)
    if c is None:
        return False
    ip = ipaddress.ip_address(c)
    return any(ip.version == n.version and ip in n for n in _nets(tuple(ranges)))


def is_protected(text):
    from nightshift import config
    return in_ranges(text, config.PROTECTED)


def is_shared(text):
    from nightshift import config
    return in_ranges(text, config.KNOWN_SHARED)


def is_known_network(text):
    from nightshift import config
    return in_ranges(text, config.KNOWN_NETWORKS)
