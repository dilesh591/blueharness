"""Authorization scope for active assessment. Nothing is probed unless this module says the target is in scope.

Why this exists: a scanner that can be pointed anywhere is an attack tool. Scanning is only legitimate against
systems the operator owns or has written permission to test. So every probing tool must pass through `Scope`,
the scope has a named owner, an approver and an expiry, and the checks fail closed:

  * a target must be a single host (IP or name); ranges, URLs with credentials, odd IP spellings
    (decimal, octal, hex, zone ids) and look-alike (IDN) names are refused
  * a hostname is in scope only if it equals a listed domain or is a true subdomain of one
  * the addresses a name RESOLVES to must be in scope too (strict_resolution, the default); otherwise a
    DNS record you do not control could point the scanner at someone else's machine
  * some addresses are never scannable, even if listed: loopback, link-local (cloud metadata), multicast,
    unspecified, reserved
  * redirects, certificate names and page links that point elsewhere are reported, never followed or added

Honest limits: scope is operator-attested, not verified (the harness cannot check you own the range);
there is no public-suffix list, so a very broad domain entry is only blocked by a short deny-list.
"""
from __future__ import annotations

import ipaddress
import re
import time
from dataclasses import dataclass
from datetime import datetime

_ALWAYS_BLOCKED = [ipaddress.ip_network(n) for n in (
    "169.254.0.0/16", "100.100.100.200/32", "fd00:ec2::254/128", "fe80::/10", "127.0.0.0/8", "::1/128",
    "0.0.0.0/8", "224.0.0.0/4", "ff00::/8", "240.0.0.0/4")]
_TINY_SUFFIXES = {"com", "net", "org", "io", "co", "uk", "co.uk", "com.au", "gov", "edu", "example", "test",
                  "local", "localhost", "internal", "app", "dev", "cloud"}
_LABEL = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
_NUMERICISH = re.compile(r"^[0-9a-fx.:]+$", re.I)


class ScopeError(ValueError):
    """A target or scope entry that must not be used. The message is safe to show."""


@dataclass(frozen=True)
class Target:
    host: str            # canonical lower-case name, or canonical IP text
    is_ip: bool
    port: int | None = None
    scheme: str | None = None


def blocked_ip(ip) -> str | None:
    ip = ipaddress.ip_address(ip)
    if getattr(ip, "ipv4_mapped", None):
        ip = ip.ipv4_mapped
    for net in _ALWAYS_BLOCKED:
        if ip.version == net.version and ip in net:
            return f"{ip} is never scannable (loopback, link-local/metadata, multicast, unspecified or reserved)"
    if ip.is_unspecified or ip.is_multicast or ip.is_loopback or ip.is_link_local:
        return f"{ip} is never scannable"
    return None


def normalize_target(raw) -> Target:
    """Parse one host from text or a URL into a canonical Target, or raise ScopeError."""
    if not isinstance(raw, str):
        raise ScopeError("target must be text")
    s = raw.strip()
    if not s or len(s) > 300 or any(ord(c) < 33 or ord(c) == 127 for c in s):
        raise ScopeError("target is empty, too long, or contains spaces or control characters")
    scheme = port = None
    rest = s
    if "://" in s:
        scheme, _, rest = s.partition("://")
        scheme = scheme.lower()
        if scheme not in ("http", "https"):
            raise ScopeError("only http and https URLs are accepted")
        rest = re.split(r"[/?#]", rest, maxsplit=1)[0]
    else:
        rest = re.split(r"[/?#]", rest, maxsplit=1)[0] if not re.fullmatch(r"[0-9a-fA-F:.]+/\d+", s) else s
    if "@" in rest:
        raise ScopeError("credentials in a target are not accepted")
    if "/" in rest:
        raise ScopeError("ranges and CIDR blocks are not accepted: give one host")
    host = rest
    if host.startswith("["):                       # [v6]:port
        end = host.find("]")
        if end < 0:
            raise ScopeError("malformed IPv6 target")
        tail, host = host[end + 1:], host[1:end]
        if tail:
            if not tail.startswith(":") or not tail[1:].isdigit():
                raise ScopeError("malformed port")
            port = int(tail[1:])
    elif host.count(":") == 1:
        host, _, p = host.partition(":")
        if not p.isdigit():
            raise ScopeError("malformed port")
        port = int(p)
    if port is not None and not 1 <= port <= 65535:
        raise ScopeError("port out of range")
    if scheme and port is None:
        port = 443 if scheme == "https" else 80
    host = host.rstrip(".").lower() if host else host
    if not host:
        raise ScopeError("missing host")
    if "%" in host:
        raise ScopeError("IPv6 zone identifiers are not accepted")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None:
        if getattr(ip, "ipv4_mapped", None):
            ip = ip.ipv4_mapped
        return Target(str(ip), True, port, scheme)
    if _NUMERICISH.match(host):
        raise ScopeError("non-canonical IP spelling (decimal, octal, hex or short form) is not accepted")
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError:
        raise ScopeError("host name cannot be converted to ASCII") from None
    labels = host.split(".")
    if len(host) > 253 or any(not _LABEL.match(lab) for lab in labels):
        raise ScopeError("host name is malformed")
    if len(labels) < 2:
        raise ScopeError("single-label host names are not accepted")
    return Target(host, False, port, scheme)


def _parse_time(v) -> float:
    if isinstance(v, (int, float)):
        return float(v)
    return datetime.fromisoformat(str(v).replace("Z", "+00:00")).timestamp()


class Scope:
    """Operator-attested permission to probe specific hosts. Immutable once built."""

    def __init__(self, domains=(), cidrs=(), owner="", approved_by="", expires=None,
                 strict_resolution=True, clock=time.time, allow_wide=False):
        self._clock = clock
        self.owner, self.approved_by = str(owner or "").strip(), str(approved_by or "").strip()
        self.strict_resolution = bool(strict_resolution)
        try:
            self.expires = _parse_time(expires) if expires is not None else None
        except (ValueError, OSError):
            raise ScopeError("scope 'expires' is not a valid time") from None
        self.domains, self.cidrs = [], []
        for d in domains:
            d = str(d).strip().lower().rstrip(".")
            if d.startswith("*."):
                d = d[2:]
            if not d or d in _TINY_SUFFIXES or len(d.split(".")) < 2 or not all(_LABEL.match(x) for x in d.split(".")):
                raise ScopeError(f"scope domain {d!r} is not acceptable (too broad or malformed)")
            self.domains.append(d)
        for c in cidrs:
            try:
                n = ipaddress.ip_network(str(c).strip(), strict=True)
            except ValueError:
                raise ScopeError(f"scope range {c!r} is not a valid network") from None
            if not allow_wide and n.prefixlen < (16 if n.version == 4 else 48):
                raise ScopeError(f"scope range {c} is wider than /16 (IPv4) or /48 (IPv6)")
            self.cidrs.append(n)

    @classmethod
    def from_dict(cls, d, **kw):
        if not isinstance(d, dict):
            raise ScopeError("scope must be an object")
        return cls(d.get("domains", []), d.get("cidrs", []), d.get("owner"), d.get("approved_by"),
                   d.get("expires"), d.get("strict_resolution", True), **kw)

    def problems(self) -> list[str]:
        out = []
        if not self.owner:
            out.append("scope has no owner")
        if not self.approved_by:
            out.append("scope has no approver")
        if self.expires is None:
            out.append("scope has no expiry")
        elif self.expires <= self._clock():
            out.append("scope has expired")
        if not (self.domains or self.cidrs):
            out.append("scope is empty")
        return out

    # ---- decisions ---------------------------------------------------------------------------
    def check_ip(self, ip) -> str | None:
        """None if the address may be probed, else the reason it may not."""
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return "not an IP address"
        why = blocked_ip(addr)
        if why:
            return why
        if getattr(addr, "ipv4_mapped", None):
            addr = addr.ipv4_mapped
        if any(addr.version == n.version and addr in n for n in self.cidrs):
            return None
        return f"{addr} is not in an authorized range"

    def check_target(self, raw) -> tuple[Target | None, str | None]:
        """(target, None) if in scope, else (None, reason). Never raises."""
        probs = self.problems()
        if probs:
            return None, "; ".join(probs)
        try:
            t = normalize_target(raw)
        except ScopeError as exc:
            return None, str(exc)
        if t.is_ip:
            why = self.check_ip(t.host)
            return (t, None) if why is None else (None, why)
        if any(t.host == d or t.host.endswith("." + d) for d in self.domains):
            return t, None
        return None, f"{t.host} is not in an authorized domain"

    def check_resolved(self, host: str, ips) -> str | None:
        """Every address a name resolves to must be acceptable; a single bad one refuses the target."""
        ips = list(ips)
        if not ips:
            return f"{host} did not resolve"
        for ip in ips:
            if self.strict_resolution:
                why = self.check_ip(ip)
            else:
                why = blocked_ip(ip)
                if why is None and not (ipaddress.ip_address(ip).is_global or self.check_ip(ip) is None):
                    why = f"{ip} is private or reserved and not in an authorized range"
            if why:
                return f"{host} resolves to {why}"
        return None

    def describe(self) -> dict:
        return {"owner": self.owner, "approved_by": self.approved_by, "domains": list(self.domains),
                "cidrs": [str(c) for c in self.cidrs], "strict_resolution": self.strict_resolution}
