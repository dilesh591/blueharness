"""Indicator and technique extraction from untrusted threat-report text.

Pure text processing: it never resolves, fetches or visits anything. Every candidate keeps the character span it came
from, and anything that must not become a blocklist or detection entry is returned in `rejected` with a reason:

  * private, loopback, link-local, reserved and other non-global addresses
  * well-known benign infrastructure (public DNS, large vendors)
  * names of internal or protected assets
  * hostnames containing non-ASCII characters (possible look-alikes; a human must review the punycode)
"""
from __future__ import annotations

import ipaddress
import re

MAX_TEXT = 100_000
MAX_CANDIDATES = 200
MAX_TOKEN = 300          # a "word" longer than this is not an indicator; it is skipped and reported
_TOKEN = re.compile(r"[^\s<>\"'`]+")

_DOT = r"(?:\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)|\.)"
_IP = re.compile(r"(?<![\w.])(?:[0-9]{1,3}" + _DOT + r"){3}[0-9]{1,3}(?![\w])", re.I)
_DOMAIN = re.compile(r"(?<![\w.@-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?" + _DOT + r")+[A-Za-z]{2,24}(?![\w-])", re.I)
_URL = re.compile(r"h(?:xx|tt)ps?\[?:?\]?//[^\s<>\"'`]{1,300}", re.I)
_SHA256 = re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{64}(?![0-9A-Fa-f])")
_TECH = re.compile(r"(?<![\w.])T1[0-9]{3}(?:\.[0-9]{3})?(?!\w)(?!\.[0-9])", re.I)
_NONASCII_HOST = re.compile(r"[^\s/\"'<>]*[^\x00-\x7f][^\s/\"'<>]*[.\[(]+[A-Za-z]{2,}")

BENIGN_IPS = {"8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "208.67.222.222"}
BENIGN_DOMAINS = {"google.com", "microsoft.com", "windowsupdate.com", "amazonaws.com", "github.com", "cloudflare.com",
                  "apple.com", "akamai.net", "office.com", "live.com"}
FILE_EXTENSIONS = {"exe", "dll", "sys", "bat", "cmd", "ps1", "vbs", "js", "jar", "php", "asp", "aspx", "jsp", "txt", "doc",
                   "docx", "xls", "xlsx", "pdf", "zip", "rar", "png", "jpg", "gif", "html", "htm", "log", "tmp", "dat",
                   "lnk", "iso", "img", "msi", "scr", "py", "sh", "bin"}
INTERNAL_SUFFIXES = (".local", ".internal", ".lan", ".corp", ".home", ".localdomain", ".intranet")
INTERNAL_DOMAINS = {"corp.example"}


def _clean(token: str) -> str:
    t = token
    for d in ("[.]", "(.)", "{.}", "[dot]", "(dot)"):
        t = re.sub(re.escape(d), ".", t, flags=re.I)
    return t


def _protected(value: str, protected: set) -> bool:
    v = value.lower()
    return any(v == p or v.endswith("." + p) for p in protected)


LAB_RANGES = ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")   # documentation ranges stand in for the internet in the lab


def extract(text, protected=(), lab_ranges=LAB_RANGES) -> dict:
    """Return candidates, rejected indicators with reasons, technique ids and whether the text was truncated.

    `lab_ranges` are treated as public (the simulation uses documentation addresses for attacker infrastructure).
    Pass () outside the lab."""
    protected = {str(p).lower() for p in protected}
    lab = [ipaddress.ip_network(r) for r in lab_ranges]
    if not isinstance(text, str):
        return {"candidates": [], "rejected": [], "techniques": [], "truncated": False, "error": "report text is missing"}
    truncated = len(text) > MAX_TEXT
    text = text[:MAX_TEXT]
    cands: dict[tuple, dict] = {}
    rejected: list[dict] = []
    seen_rej: set = set()

    def reject(kind, value, why):
        if (kind, value) not in seen_rej and len(rejected) < MAX_CANDIDATES:
            seen_rej.add((kind, value))
            rejected.append({"type": kind, "value": str(value)[:80], "reason": why})

    def add(kind, value, span, defanged):
        if (kind, value) not in cands and len(cands) < MAX_CANDIDATES:
            cands[(kind, value)] = {"type": kind, "value": value, "span": list(span), "defanged": defanged}

    def glued(span):
        """True if a non-ASCII, non-space character touches the match (a look-alike separator or glued text)."""
        a, b = span
        before = text[a - 1] if a > 0 else " "
        after = text[b] if b < len(text) else " "
        return any(not c.isascii() and not c.isspace() for c in (before, after))

    url_spans = []
    for m in _URL.finditer(text):
        url_spans.append(m.span())
        raw = _clean(m.group(0))
        host = re.sub(r"^h(?:xx|tt)ps?\[?:?\]?//", "", raw, flags=re.I)
        host = re.split(r"[/:?#]", host, maxsplit=1)[0].strip(".").lower()
        if host:
            _consider_host(host, m.span(), m.group(0) != raw, protected, add, reject, lab)

    def inside_url(span):
        return any(a <= span[0] and span[1] <= b for a, b in url_spans)

    oversized = 0
    for tm in _TOKEN.finditer(text):          # regexes only ever see short tokens, so no input can make them run long
        tok, base = tm.group(0), tm.start()
        if len(tok) > MAX_TOKEN:
            oversized += 1
            continue
        for m in _IP.finditer(tok):
            span = (base + m.start(), base + m.end())
            if inside_url(span):
                continue
            if glued(span):
                reject("ip", _clean(m.group(0)), "touches non-ASCII characters: possible look-alike separator, needs human review")
                continue
            _consider_host(_clean(m.group(0)), span, m.group(0) != _clean(m.group(0)), protected, add, reject, lab, force_ip=True)
        for m in _DOMAIN.finditer(tok):
            span = (base + m.start(), base + m.end())
            if inside_url(span):
                continue
            val = _clean(m.group(0)).lower().strip(".")
            if re.fullmatch(r"[0-9.]+", val):
                continue    # an address, handled above
            if glued(span):
                reject("domain", val, "touches non-ASCII characters: possible look-alike separator, needs human review")
                continue
            _consider_host(val, span, m.group(0).lower() != val, protected, add, reject, lab)
        for m in _NONASCII_HOST.finditer(tok):
            reject("domain", m.group(0)[:60].encode("ascii", "backslashreplace").decode(),
                   "contains non-ASCII characters: possible look-alike, needs human review")
    for m in _SHA256.finditer(text):
        add("sha256", m.group(0).lower(), m.span(), False)

    techs = sorted({t.upper() for t in _TECH.findall(text)})
    return {"candidates": sorted(cands.values(), key=lambda c: c["span"][0]), "rejected": rejected,
            "techniques": techs, "truncated": truncated, "oversized_tokens": oversized,
            "capped": len(cands) >= MAX_CANDIDATES}


def _consider_host(value, span, defanged, protected, add, reject, lab=(), force_ip=False):
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        ip = None
    if ip is None and force_ip:
        reject("ip", value, "not a valid address (leading zeros or a number out of range)")
        return
    if ip is not None:
        if value in BENIGN_IPS:
            reject("ip", value, "well-known benign infrastructure")
        elif (not ip.is_global and not any(ip in n for n in lab if n.version == ip.version)) or ip.is_multicast:
            reject("ip", value, "private, reserved or non-global address")
        elif _protected(value, protected):
            reject("ip", value, "names a protected or internal asset")
        else:
            add("ip", str(ip), span, defanged)
        return
    if any(value == d or value.endswith("." + d) for d in BENIGN_DOMAINS):
        reject("domain", value, "well-known benign infrastructure")
    elif value.endswith(INTERNAL_SUFFIXES) or any(value == d or value.endswith("." + d) for d in INTERNAL_DOMAINS):
        reject("domain", value, "internal domain")
    elif _protected(value, protected):
        reject("domain", value, "names a protected or internal asset")
    elif value.rsplit(".", 1)[-1] in FILE_EXTENSIONS:
        reject("domain", value, "looks like a file name, not a domain")
    elif "." not in value or len(value) > 120:
        reject("domain", value, "not a usable domain")
    else:
        add("domain", value, span, defanged)
