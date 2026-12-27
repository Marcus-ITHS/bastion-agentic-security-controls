#!/usr/bin/env python3
# File: ~/ai-secops/zone4/zone4_ioc_gate.py
# WHY: Deterministic allow-only Zone-4 IOC validator & <1,500-token (5,200 char) response bounder (DR127).
from __future__ import annotations

import ipaddress
import json
import re
from typing import Any

BLOCKED_TLDS = frozenset({
    "local", "internal", "corp", "lan", "home", "arpa", "localhost",
    "localdomain", "intranet", "private", "home.arpa", "localnet",
    "test", "example", "invalid", "onion", "i2p",
})
CGNAT_NET = ipaddress.IPv4Network("100.64.0.0/10")
BENCH_NET = ipaddress.IPv4Network("198.18.0.0/15")
DOC_V4 = (
    ipaddress.IPv4Network("192.0.2.0/24"),
    ipaddress.IPv4Network("198.51.100.0/24"),
    ipaddress.IPv4Network("203.0.113.0/24"),
)
DOC_V6 = ipaddress.IPv6Network("2001:db8::/32")

IPV4_RE = re.compile(r"^(?:0|[1-9]\d{0,2})(?:\.(?:0|[1-9]\d{0,2})){3}$")
FQDN_RE = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
HASH_RE = re.compile(r"^(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$")
CVE_RE = re.compile(r"^CVE-(?:1999|20[0-9]{2})-[0-9]{4,7}$")
EUVD_RE = re.compile(r"^EUVD-20[0-9]{2}-[0-9]{4,7}$")
GHSA_RE = re.compile(r"^GHSA-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}$")
CPE23_RE = re.compile(
    r"^cpe:2\.3:[aho\*\-]:[a-zA-Z0-9._\-~%\*\?\\]+:[a-zA-Z0-9._\-~%\*\?\\]+(?::[a-zA-Z0-9._\-~%\*\?\\]+){0,8}$"
)
MAX_RESPONSE_CHARS = 5200


def validate_public_ip(val: str) -> bool:
    s = val.strip()
    if "%" in s or "/" in s:
        return False
    try:
        ip = ipaddress.ip_address(s)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv4Address):
        if not IPV4_RE.match(s):
            return False
        return ip.is_global and ip not in CGNAT_NET and ip not in BENCH_NET and not any(ip in n for n in DOC_V4)
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None or ip.sixtofour is not None or ip.teredo is not None:
            return False
        return ip.is_global and ip not in DOC_V6
    return False


def validate_public_domain(val: str) -> bool:
    s = val.strip().lower().rstrip(".")
    if not FQDN_RE.match(s):
        return False
    labels = s.split(".")
    if labels[-1] in BLOCKED_TLDS or labels[-1].isdigit():
        return False
    if len(labels) >= 2 and f"{labels[-2]}.{labels[-1]}" in BLOCKED_TLDS:
        return False
    return True


def classify_allowed_ioc(val: str) -> str | None:
    s = val.strip()
    if not s or len(s) > 256 or any(c.isspace() for c in s):
        return None
    if CVE_RE.match(s.upper()):
        return "cve"
    if EUVD_RE.match(s.upper()):
        return "euvd"
    if GHSA_RE.match(s):
        return "ghsa"
    if CPE23_RE.match(s):
        return "cpe23"
    if HASH_RE.match(s):
        return "hash"
    if validate_public_ip(s):
        return "public_ip"
    if validate_public_domain(s):
        return "public_domain"
    return None


def bound_response(payload: Any, max_chars: int = MAX_RESPONSE_CHARS) -> str:
    text = payload if isinstance(payload, str) else json.dumps(payload, separators=(",", ":"), ensure_ascii=True)
    if len(text) <= max_chars:
        return text
    omitted = len(text) - max_chars
    return text[:max_chars] + f"\n... [TRUNCATED_BY_ZONE4_GATEWAY: {omitted} chars omitted for 16K budget]"
