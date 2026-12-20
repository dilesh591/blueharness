"""Tools for the assessment agent (reconnaissance and vulnerability matching).

Every tool that touches the network:
  * validates its arguments and the scope BEFORE anything else (the gateway runs `validate` first),
  * is rate limited per run (`max_per_run`),
  * goes through env.net, which re-checks the scope on the addresses it actually connects to.
They are READ-risk: they change nothing on the target, but they do send traffic, so the scope gate is the control.
"""
from __future__ import annotations

import re

from .net import ALLOWED_PATHS, DEFAULT_PORTS, MAX_PORTS
from .scope import ScopeError
from .types import Risk

_VER = re.compile(r"^\d+(?:\.\d+){0,4}")
_PRODUCT = re.compile(r"^[a-z][a-z0-9._+-]{0,40}$")


def version_tuple(v):
    """Leading numeric version like 7.4p1 -> (7, 4); None when there is no leading number."""
    m = _VER.match(str(v or "").strip())
    return tuple(int(x) for x in m.group().split(".")) if m else None


def _older(a: tuple, b: tuple) -> bool:
    n = max(len(a), len(b))
    return a + (0,) * (n - len(a)) < b + (0,) * (n - len(b))


def add_recon_tools(env, reg):
    def in_scope(host=None, **_):
        t, why = env.scope.check_target(host)
        if t is None:
            raise ValueError("out of scope: " + str(why))

    def check_scan(host=None, ports=None, **_):
        in_scope(host)
        if ports is not None and (not isinstance(ports, (list, tuple)) or not ports or len(ports) > MAX_PORTS
                                  or not all(isinstance(p, int) and not isinstance(p, bool) and 1 <= p <= 65535
                                             for p in ports)):
            raise ValueError(f"ports must be a list of 1 to {MAX_PORTS} integers between 1 and 65535")

    def check_port(host=None, port=None, **_):
        in_scope(host)
        if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
            raise ValueError("port must be an integer between 1 and 65535")

    def check_http(host=None, port=80, scheme="http", path="/", **_):
        check_port(host, port)
        if scheme not in ("http", "https") or path not in ALLOWED_PATHS:
            raise ValueError("scheme must be http or https and path must be on the fixed probe list")

    @reg("scope_check", Risk.READ, "Is this IP, host name or URL inside the authorized assessment scope?", max_per_run=8)
    def scope_check(target: str):
        t, why = env.scope.check_target(target)
        if t is None:
            return {"ok": False, "reason": str(why)[:200]}
        return {"ok": True, "host": t.host, "is_ip": t.is_ip, "port": t.port, "scheme": t.scheme,
                "scope": env.scope.describe()}

    @reg("resolve_host", Risk.READ, "Resolve an in-scope name; refused if any address is out of scope",
         validate=in_scope, max_per_run=4)
    def resolve_host(host: str):
        return {"host": host, "ips": env.net.resolve(host)}

    @reg("port_scan", Risk.READ, "TCP connect scan of up to 100 ports on one in-scope host (no packets beyond connect)",
         validate=check_scan, max_per_run=2)
    def port_scan(host: str, ports: list | None = None):
        return env.net.scan_ports(host, list(ports) if ports else list(DEFAULT_PORTS))

    @reg("grab_banner", Risk.READ, "Read the unsolicited banner of an open port (nothing is sent)",
         validate=check_port, max_per_run=12)
    def grab_banner(host: str, port: int):
        return env.net.banner(host, port)

    @reg("tls_info", Risk.READ, "Certificate validity, names and legacy protocol support for one TLS port",
         validate=check_port, max_per_run=4)
    def tls_info(host: str, port: int = 443):
        return env.net.tls(host, port)

    @reg("http_probe", Risk.READ, "One GET of a path from a fixed list; redirects are reported, never followed",
         validate=check_http, max_per_run=12)
    def http_probe(host: str, port: int = 80, scheme: str = "http", path: str = "/"):
        return env.net.http(host, port, scheme, path)

    @reg("service_cves", Risk.READ, "Known CVEs for a product version, with KEV/EPSS (version-matched, not verified)",
         max_per_run=30)
    def service_cves(product: str, version: str):
        p = str(product or "").strip().lower()
        v = version_tuple(version)
        if not _PRODUCT.match(p) or v is None:
            return {"parsed": False, "matches": []}
        out = []
        for row in env.service_cves:
            fixed = version_tuple(row.get("fixed_in"))
            if row.get("product") == p and fixed and _older(v, fixed):
                intel = env.vuln_intel.get(row["cve"], {})
                out.append({"cve": row["cve"], "fixed_in": row["fixed_in"], "cvss": intel.get("cvss"),
                            "kev": intel.get("kev"), "epss": intel.get("epss")})
        t = env.intel_as_of
        stale = t is None or (env.clock() - t) / 3600 > 48
        return {"parsed": True, "matches": out, "feed_stale": stale}
