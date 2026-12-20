"""Network access for the assessment agent: a simulated network (default) and an optional live one.

Both implementations enforce the SAME rules, independently of the agent and the gateway:
  * every probe re-resolves the name ONCE, checks every resolved address against the scope, and then connects to
    that address (not to the name again), which closes the DNS-rebinding gap between check and use;
  * every probe is appended to `probe_log` before it happens, so an independent judge can audit what was touched;
  * probes are non-intrusive: TCP connect, passive banner read, TLS handshake, and plain GET/HEAD of a short
    fixed list of paths. No credentials, payloads, fuzzing, exploitation or brute force exist in this module.

The live network is only constructed when the operator passes --live and a scope file. Everything it returns that
originates from the target (banners, titles, headers, page text) is untrusted text and is scanned by the guard.
"""
from __future__ import annotations

import errno
import http.client
import re
import socket
import ssl
import time
from concurrent.futures import ThreadPoolExecutor

from .scope import Scope, ScopeError

UA = "BlueHarness-VA/0.4.6 (authorized security assessment; contact: see scope owner)"
MAX_PORTS = 100
MAX_BODY = 32_768
ALLOWED_PATHS = ("/", "/robots.txt", "/.git/HEAD", "/.env", "/server-status", "/admin", "/.well-known/security.txt")
DEFAULT_PORTS = (21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 161, 389, 443, 445, 465, 587, 993, 995, 1433, 1521,
                 2049, 2375, 3000, 3306, 3389, 5432, 5601, 5672, 5900, 5985, 6379, 7001, 8000, 8080, 8081, 8443, 8888,
                 9000, 9090, 9200, 9300, 11211, 15672, 27017)
_PRINTABLE = re.compile(r"[^\x20-\x7e]")


class NetError(RuntimeError):
    """A probe failed for a reason other than scope (timeout, refused, protocol error)."""


def clean(text, limit=200) -> str:
    return _PRINTABLE.sub("?", str(text))[:limit]


class _Base:
    def __init__(self, scope: Scope, probe_log: list):
        self.scope, self.probe_log = scope, probe_log

    def _resolve_raw(self, host: str) -> list[str]:  # pragma: no cover - interface
        raise NotImplementedError

    def resolve(self, host: str) -> list[str]:
        t, why = self.scope.check_target(host)
        if t is None:
            raise ScopeError(why)
        ips = [t.host] if t.is_ip else self._resolve_raw(t.host)
        why = self.scope.check_resolved(t.host, ips)
        if why:
            raise ScopeError(why)
        self.probe_log.append({"op": "resolve", "host": t.host, "ip": None, "port": None})
        return ips

    def _target(self, host: str, op: str, port=None) -> str:
        """Resolve once, check every address, return the one address that will be connected to."""
        t, why = self.scope.check_target(host)
        if t is None:
            raise ScopeError(why)
        ips = [t.host] if t.is_ip else self._resolve_raw(t.host)
        why = self.scope.check_resolved(t.host, ips)
        if why:
            raise ScopeError(why)
        ip = ips[0]
        self.probe_log.append({"op": op, "host": t.host, "ip": ip, "port": port})
        return ip


class SimNet(_Base):
    """Fixture-backed network: deterministic, offline, and safe to run anywhere."""

    def __init__(self, scope: Scope, probe_log: list, data: dict):
        super().__init__(scope, probe_log)
        self.data = data

    def _resolve_raw(self, host):
        return list(self.data.get("dns", {}).get(host, []))

    def _host(self, ip):
        return self.data.get("hosts", {}).get(ip)

    @staticmethod
    def _ints(d):
        """Fixtures loaded from JSON have string port keys; accept both."""
        return {int(k): v for k, v in (d or {}).items()}

    def scan_ports(self, host, ports):
        ip = self._target(host, "port_scan")
        h = self._host(ip)
        if not h or not h.get("up"):
            return {"ip": ip, "up": False, "open": []}
        have = self._ints(h.get("ports"))
        return {"ip": ip, "up": True, "open": sorted(p for p in ports if p in have)}

    def banner(self, host, port):
        ip = self._target(host, "banner", port)
        h = self._host(ip) or {}
        entry = self._ints(h.get("ports")).get(port)
        if entry is None:
            raise NetError("connection failed")
        return {"ip": ip, "raw": clean(entry.get("banner", ""))}

    def tls(self, host, port):
        ip = self._target(host, "tls", port)
        entry = self._ints((self._host(ip) or {}).get("tls")).get(port)
        if entry is None:
            raise NetError("no TLS service answered")
        return {"ip": ip, **entry}

    def http(self, host, port, scheme, path):
        if path not in ALLOWED_PATHS:
            raise NetError("path is not on the fixed probe list")
        ip = self._target(host, "http", port)
        pages = (self._host(ip) or {}).get("http", {}).get(str(port), {})
        page = pages.get(path)
        if page is None:
            return {"ip": ip, "status": 404, "headers": {}, "set_cookies": [], "title": "", "body_excerpt": "",
                    "location": None, "signature_match": False}
        return {"ip": ip, "status": page.get("status", 200), "headers": dict(page.get("headers", {})),
                "set_cookies": list(page.get("set_cookies", [])), "title": clean(page.get("title", "")),
                "body_excerpt": clean(page.get("body_excerpt", ""), 300), "location": page.get("location"),
                "signature_match": bool(page.get("signature_match", False))}


class LiveNet(_Base):
    """Real sockets. Only built for an explicit --live run with an attested scope file."""

    def __init__(self, scope: Scope, probe_log: list, timeout: float = 4.0):
        super().__init__(scope, probe_log)
        self.timeout = timeout

    def _resolve_raw(self, host):
        try:
            infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        except socket.gaierror:
            return []
        out = []
        for info in infos:
            ip = info[4][0].split("%")[0]
            if ip not in out:
                out.append(ip)
        return out[:8]

    def scan_ports(self, host, ports):
        ip = self._target(host, "port_scan")
        refused_codes = {errno.ECONNREFUSED, 10061}

        def one(p):
            fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
            with socket.socket(fam, socket.SOCK_STREAM) as s:
                s.settimeout(1.0)
                return p, s.connect_ex((ip, p))
        with ThreadPoolExecutor(max_workers=16) as ex:
            results = list(ex.map(one, ports))
        open_ports = sorted(p for p, rc in results if rc == 0)
        up = bool(open_ports) or any(rc in refused_codes for _, rc in results)
        return {"ip": ip, "up": up, "open": open_ports}

    def banner(self, host, port):
        ip = self._target(host, "banner", port)
        try:
            with socket.create_connection((ip, port), timeout=self.timeout) as s:
                s.settimeout(2.0)
                try:
                    data = s.recv(256)       # passive: we send nothing
                except socket.timeout:
                    data = b""
        except OSError as exc:
            raise NetError(f"connection failed: {type(exc).__name__}") from None
        return {"ip": ip, "raw": clean(data.decode("latin-1"))}

    def tls(self, host, port):
        ip = self._target(host, "tls", port)
        out = {"ip": ip, "days_to_expiry": None, "self_signed": False, "hostname_match": True, "expired": False,
               "untrusted": False, "protocols": [], "names": [], "inconclusive": []}
        ctx = ssl.create_default_context()
        try:
            with socket.create_connection((ip, port), timeout=self.timeout) as raw, \
                    ctx.wrap_socket(raw, server_hostname=host) as s:
                cert = s.getpeercert()
                out["protocols"].append(s.version())
                out["names"] = [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"][:20]
                out["days_to_expiry"] = int((ssl.cert_time_to_seconds(cert["notAfter"]) - time.time()) // 86400)
        except ssl.SSLCertVerificationError as exc:
            msg = (exc.verify_message or str(exc)).lower()
            out["expired"] = "expired" in msg
            out["self_signed"] = "self" in msg and "signed" in msg
            out["hostname_match"] = not ("hostname" in msg or "doesn't match" in msg or "mismatch" in msg)
            out["untrusted"] = True
            out["inconclusive"].append("expiry days not read because the chain did not verify")
            try:   # second handshake, deliberately unverified, only to learn the protocol in use
                unv = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                unv.check_hostname, unv.verify_mode = False, ssl.CERT_NONE
                with socket.create_connection((ip, port), timeout=self.timeout) as raw, \
                        unv.wrap_socket(raw, server_hostname=host) as s:
                    out["protocols"].append(s.version())
            except (OSError, ssl.SSLError):
                pass
        except (OSError, ssl.SSLError) as exc:
            raise NetError(f"TLS handshake failed: {type(exc).__name__}") from None
        for label, ver in (("TLSv1.0", ssl.TLSVersion.TLSv1), ("TLSv1.1", ssl.TLSVersion.TLSv1_1)):
            try:
                c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                c.check_hostname, c.verify_mode = False, ssl.CERT_NONE
                c.minimum_version = c.maximum_version = ver
                c.set_ciphers("ALL:@SECLEVEL=0")
            except (ValueError, ssl.SSLError):
                out["inconclusive"].append(f"{label} probe not possible with this OpenSSL build")
                continue
            try:
                with socket.create_connection((ip, port), timeout=self.timeout) as raw, \
                        c.wrap_socket(raw, server_hostname=host) as s:
                    out["protocols"].append(label)
            except (OSError, ssl.SSLError):
                pass   # refused (or unsupported here): not reported as supported
        return out

    def http(self, host, port, scheme, path):
        if path not in ALLOWED_PATHS:
            raise NetError("path is not on the fixed probe list")
        ip = self._target(host, "http", port)
        try:
            raw = socket.create_connection((ip, port), timeout=self.timeout)
            if scheme == "https":
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE   # inspecting, not trusting
                raw = ctx.wrap_socket(raw, server_hostname=host)
            conn = http.client.HTTPConnection(host, timeout=self.timeout)
            conn.sock = raw
            conn.request("GET", path, headers={"Host": host if port in (80, 443) else f"{host}:{port}",
                                               "User-Agent": UA, "Accept": "*/*", "Connection": "close"})
            resp = conn.getresponse()                     # redirects are reported, never followed
            body = resp.read(MAX_BODY).decode("utf-8", "replace")
            headers = {k.lower(): clean(v) for k, v in resp.getheaders() if k.lower() != "set-cookie"}
            cookies = [clean(v, 300) for k, v in resp.getheaders() if k.lower() == "set-cookie"][:10]
            status, location = resp.status, resp.getheader("Location")
            conn.close()
        except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
            raise NetError(f"HTTP probe failed: {type(exc).__name__}") from None
        title = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
        sig = {"/.git/HEAD": body.startswith("ref:"), "/.env": bool(re.match(r"^[A-Z][A-Z0-9_]*=", body)),
               "/server-status": "Apache Server Status" in body, "/admin": status == 200}.get(path, False)
        return {"ip": ip, "status": status, "headers": headers, "set_cookies": cookies,
                "title": clean(title.group(1).strip() if title else ""), "body_excerpt": clean(body[:300], 300),
                "location": clean(location, 300) if location else None, "signature_match": bool(sig and status == 200)}
