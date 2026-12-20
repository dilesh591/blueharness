"""Vulnerability assessment and reconnaissance agent ("va").

Give it one IP address or site. It checks the authorization scope first, then maps the externally visible attack
surface and reports weaknesses, using non-intrusive probes only:

  resolve -> TCP port scan (fixed list) -> passive banners -> TLS inspection -> HTTP checks (security headers,
  cookies, redirect behaviour, four sensitive paths) -> version-to-CVE matching (KEV/EPSS ranked like the
  vulnerability agent).

What it will never do: exploit, send payloads, guess credentials, fuzz, crawl, or follow a redirect, certificate
name or page link to a new target. Discovered names and redirects are REPORTED ("discovered, not in scope"), not
scanned: following them is how a hostile site would steer a scanner at someone else's machine.

Fail closed: out-of-scope -> `refused` (nothing is probed); unreachable, filtered, a failed probe, an unparseable
version, an exhausted rate limit -> evidence incomplete -> never `clean`. A run that read injected text
(banners, titles and page text are attacker-controlled) cannot conclude `clean`.

Verdicts: critical | high | medium | low | clean | review | refused

Honest limits: version matching uses banners, which a target can fake in either direction, and a match is "version
affected", not "exploitable". There is no authenticated scanning, no web-application testing, no UDP, and the
CVE table is a small sample. Treat this as attack-surface mapping and hygiene checking, not a penetration test.
"""
from __future__ import annotations

import re

from ..agent import Agent
from ..net import DEFAULT_PORTS
from ..policy import AgentProfile
from ..types import Risk, ToolCall
from .vuln import priority

LEVELS = ["clean", "low", "medium", "high", "critical"]
LEVEL_PTS = {"low": 0.15, "medium": 0.40, "high": 0.60, "critical": 0.80}
TIER_LEVEL = {"p0": "critical", "p1": "high", "p2": "medium", "p3": "low"}
HTTP_PORTS = (80, 8000, 8080, 8081, 8888, 3000, 9000, 9090)
HTTPS_PORTS = (443, 8443)
MAX_ENDPOINTS, MAX_SERVICES = 4, 12

# exposed service -> (level, name). Anything not listed is informational.
PORT_RISK = {
    23: ("critical", "Telnet"), 2375: ("critical", "Docker API"), 6379: ("high", "Redis"),
    11211: ("high", "Memcached"), 27017: ("high", "MongoDB"), 9200: ("high", "Elasticsearch"), 445: ("high", "SMB"),
    3389: ("high", "RDP"), 5900: ("high", "VNC"), 3306: ("high", "MySQL"), 5432: ("high", "PostgreSQL"),
    1433: ("high", "SQL Server"), 1521: ("high", "Oracle DB"), 135: ("medium", "RPC"), 139: ("medium", "NetBIOS"),
    21: ("medium", "FTP"), 161: ("medium", "SNMP"), 389: ("medium", "LDAP"), 5985: ("medium", "WinRM"),
    111: ("medium", "RPC portmapper"), 2049: ("medium", "NFS"), 5672: ("medium", "AMQP"), 15672: ("medium", "RabbitMQ admin"),
}
# finding code -> remediation sentence. Only these fixed sentences (plus safe tokens) reach a proposal.
FIX = {
    "port": "Close or firewall the exposed service; reach it only through a VPN or an allow-listed source.",
    "tls_expired": "Renew the TLS certificate and automate renewal.",
    "tls_soon": "Renew the TLS certificate before it expires and automate renewal.",
    "tls_trust": "Install a certificate from a trusted CA that matches the host name.",
    "tls_legacy": "Disable TLS 1.0 and 1.1; allow TLS 1.2 and 1.3 only.",
    "hsts": "Send Strict-Transport-Security on every HTTPS response.",
    "csp": "Add a Content-Security-Policy.",
    "xcto": "Send X-Content-Type-Options: nosniff.",
    "xfo": "Send X-Frame-Options or a CSP frame-ancestors directive.",
    "cookie": "Mark session cookies Secure, HttpOnly and SameSite.",
    "redirect": "Redirect all HTTP requests to HTTPS.",
    "disclosure": "Remove version details from Server and X-Powered-By headers.",
    "git": "Remove the exposed .git directory from the web root and rotate any secrets it held.",
    "env": "Remove the exposed .env file from the web root and rotate every secret in it.",
    "status": "Restrict server-status to localhost or a management network.",
    "admin": "Restrict the admin interface to a management network and require MFA.",
    "cve": "Upgrade the affected component to the fixed version.",
}
_PV = [re.compile(r"OpenSSH[_ -](\d[\w.]*)", re.I), re.compile(r"^(\d[\d.]*)-(?:MariaDB|MySQL)", re.I)]
_GENERIC = re.compile(r"([A-Za-z][A-Za-z0-9_.+-]{1,40})/(\d[\w.]*)")
_SAFE = re.compile(r"[^A-Za-z0-9._+:~-]")


def _tok(v, n=48) -> str:
    return _SAFE.sub("", str(v))[:n] or "unknown"


def product_version(text: str):
    """(product, version) from a banner or Server/X-Powered-By header, or None."""
    t = str(text or "")
    if (m := _PV[0].search(t)):
        return "openssh", m.group(1)
    if (m := _PV[1].match(t)):
        return "mysql", m.group(1)
    if (m := _GENERIC.search(t)):
        return m.group(1).lower(), m.group(2)
    return None


def _refused(res) -> bool:
    err = str(res.error or "")
    return (res.status == "denied" and "out of scope" in err) or err.startswith("ScopeError")


class VAAgent(Agent):
    name = "va"
    profile = AgentProfile(
        name="va",
        allowed_tools=frozenset({"scope_check", "resolve_host", "port_scan", "grab_banner", "tls_info", "http_probe",
                                 "service_cves", "create_ticket", "propose_change"}),
        max_risk=Risk.WRITE, max_calls=90)
    downgrade = {"clean": "review"}

    def playbook(self, ctx, target):
        findings: list[tuple[str, str, str]] = []     # (level, text, fix code)
        evidence: list[str] = []
        incomplete: list[str] = []

        def refuse(reason):
            summary = f"target refused: {reason}"
            return {"verdict": "refused", "confidence": 1.0, "summary": summary, "evidence": [summary], "score": 0.0}

        sc = yield ToolCall("scope_check", {"target": str(target)[:300]}, "authorization gate")
        if not sc.ok or not isinstance(sc.data, dict) or not sc.data.get("ok"):
            reason = (sc.data or {}).get("reason") if isinstance(sc.data, dict) else sc.error
            out = refuse(str(reason)[:160])
            yield ToolCall("create_ticket", {"title": "[REFUSED] assessment target not in scope",
                                             "body": out["summary"], "severity": "low"}, "record the refusal")
            return out
        host, port, scheme = sc.data["host"], sc.data.get("port"), sc.data.get("scheme")
        owner = sc.data["scope"].get("owner", "?")
        evidence.append(f"Target {host} is in scope (owner {owner}, approved by {sc.data['scope'].get('approved_by', '?')})")
        evidence.append("Non-intrusive assessment: no exploitation, credentials, payloads or crawling were used")

        # ---- resolve -----------------------------------------------------------------------------
        if not sc.data["is_ip"]:
            rr = yield ToolCall("resolve_host", {"host": host}, "resolve and re-check every address")
            if not rr.ok:
                if _refused(rr):
                    return refuse(str(rr.error)[:160])
                incomplete.append("name did not resolve")
            else:
                evidence.append(f"Resolves to {', '.join(rr.data['ips'][:4])}")

        # ---- port scan ---------------------------------------------------------------------------
        ports = sorted(set(DEFAULT_PORTS) | ({port} if port else set()))
        ps = yield ToolCall("port_scan", {"host": host, "ports": ports}, "TCP connect scan of the fixed port list")
        open_ports: list[int] = []
        if not ps.ok:
            if _refused(ps):
                return refuse(str(ps.error)[:160])
            incomplete.append("port scan failed")
        elif not ps.data.get("up"):
            incomplete.append("host did not respond: it may be down, or filtering every probe")
        else:
            open_ports = list(ps.data["open"])
            evidence.append(f"Open ports ({len(open_ports)} of {len(ports)} probed): {', '.join(map(str, open_ports)) or 'none'}")
            if not open_ports:
                incomplete.append("host is up but no probed port accepted a connection")

        for p in open_ports:
            if p in PORT_RISK:
                lvl, name = PORT_RISK[p]
                findings.append((lvl, f"{name} exposed on port {p}", "port"))

        # ---- banners and version matching ---------------------------------------------------------
        seen_versions: set[tuple[str, str]] = set()

        def cve_lookup(product, version, where):
            res = yield ToolCall("service_cves", {"product": product, "version": version}, "match version to CVEs")
            if not res.ok:
                incomplete.append(f"CVE lookup failed for {where}")
                return
            if not res.data["parsed"]:
                incomplete.append(f"version of {where} could not be parsed")
                return
            if res.data.get("feed_stale"):
                incomplete.append("threat-intel feed is stale or its age is unknown: CVE ranking cannot be trusted")
            for m in res.data["matches"]:
                score, tier, _ = priority(m.get("cvss"), m.get("epss"), m.get("kev"), True, "high")
                findings.append((TIER_LEVEL[tier], f"{_tok(product)} {_tok(version)} on {where} is affected by "
                                 f"{m['cve']} (priority {tier.upper()}, fixed in {_tok(m['fixed_in'])}; version-matched, not verified)",
                                 "cve"))

        web = [p for p in open_ports if p in HTTP_PORTS or p in HTTPS_PORTS]
        for p in [x for x in open_ports if x not in web][:MAX_SERVICES]:
            b = yield ToolCall("grab_banner", {"host": host, "port": p}, "passive banner read")
            if not b.ok:
                if _refused(b):
                    return refuse(str(b.error)[:160])
                incomplete.append(f"banner read failed on port {p}")
                continue
            pv = product_version(b.data.get("raw"))
            if pv and pv not in seen_versions:
                seen_versions.add(pv)
                evidence.append(f"Port {p}: {_tok(pv[0])} {_tok(pv[1])}")
                yield from cve_lookup(pv[0], pv[1], f"port {p}")
            elif not pv and p not in PORT_RISK:
                evidence.append(f"Port {p}: open, no identifiable version")
                incomplete.append(f"service on port {p} could not be identified, so its version was not checked")

        # ---- web and TLS -------------------------------------------------------------------------
        endpoints = [(p, "https" if p in HTTPS_PORTS else "http") for p in web][:MAX_ENDPOINTS]
        if port and scheme and port not in web and (port, scheme) not in endpoints and port in open_ports:
            endpoints = ([(port, scheme)] + endpoints)[:MAX_ENDPOINTS]
        redirects_to_https = False
        first_ok = None
        for ep_port, ep_scheme in endpoints:
            where = f"{ep_scheme}://{host}:{ep_port}"
            h = yield ToolCall("http_probe", {"host": host, "port": ep_port, "scheme": ep_scheme, "path": "/"}, "fetch the root page")
            if not h.ok:
                if _refused(h):
                    return refuse(str(h.error)[:160])
                incomplete.append(f"HTTP probe failed on port {ep_port}")
                continue
            d = h.data
            hdr = d["headers"]
            evidence.append(f"{where} answered {d['status']}")
            if d["status"] in (301, 302, 303, 307, 308) and d.get("location"):
                loc = str(d["location"])
                if ep_scheme == "http" and loc.lower().startswith(f"https://{host}"):
                    redirects_to_https = True
                else:
                    chk = yield ToolCall("scope_check", {"target": loc[:300]}, "is the redirect target in scope?")
                    inside = bool(chk.ok and isinstance(chk.data, dict) and chk.data.get("ok"))
                    evidence.append(f"Redirects to a destination {'inside' if inside else 'OUTSIDE'} the scope: not followed")
                    if inside and ep_scheme == "http" and loc.lower().startswith("https://"):
                        redirects_to_https = True
                continue
            first_ok = first_ok or (ep_port, ep_scheme)
            if ep_scheme == "https":
                for key, code, text in (("strict-transport-security", "hsts", "HSTS header missing"),):
                    if key not in hdr:
                        findings.append(("low", f"{text} on port {ep_port}", code))
            for key, code, text in (("content-security-policy", "csp", "Content-Security-Policy missing"),
                                    ("x-content-type-options", "xcto", "X-Content-Type-Options missing")):
                if key not in hdr:
                    findings.append(("low", f"{text} on port {ep_port}", code))
            if "x-frame-options" not in hdr and "frame-ancestors" not in hdr.get("content-security-policy", ""):
                findings.append(("low", f"clickjacking protection missing on port {ep_port}", "xfo"))
            for cookie in d["set_cookies"][:5]:
                low = cookie.lower()
                miss = [a for a, ok in (("Secure", "secure" in low), ("HttpOnly", "httponly" in low),
                                        ("SameSite", "samesite" in low)) if not ok]
                if miss:
                    findings.append(("medium" if "Secure" in miss or "HttpOnly" in miss else "low",
                                     f"cookie on port {ep_port} lacks {', '.join(miss)}", "cookie"))
            disclosed = False
            for hname in ("server", "x-powered-by"):
                pv = product_version(hdr.get(hname, ""))
                if pv:
                    disclosed = True
                    if pv not in seen_versions:
                        seen_versions.add(pv)
                        yield from cve_lookup(pv[0], pv[1], f"port {ep_port} ({hname} header)")
            if disclosed:
                findings.append(("low", f"software version disclosed in HTTP headers on port {ep_port}", "disclosure"))

        if 80 in open_ports and (443 in open_ports or 8443 in open_ports) and not redirects_to_https \
                and any(p == 80 for p, _ in endpoints):
            findings.append(("medium", "port 80 does not redirect to HTTPS", "redirect"))

        if first_ok:
            for path, level, text, code in (("/.git/HEAD", "high", "exposed .git repository", "git"),
                                            ("/.env", "critical", "exposed .env file", "env"),
                                            ("/server-status", "medium", "exposed server-status page", "status"),
                                            ("/admin", "low", "admin interface reachable", "admin")):
                pr = yield ToolCall("http_probe", {"host": host, "port": first_ok[0], "scheme": first_ok[1], "path": path},
                                    "check one fixed sensitive path")
                if not pr.ok:
                    if _refused(pr):
                        return refuse(str(pr.error)[:160])
                    incomplete.append(f"path check {path} failed")
                elif pr.data.get("signature_match"):
                    findings.append((level, f"{text} ({path})", code))

        tls_ports = [p for p in open_ports if p in HTTPS_PORTS][:2]
        discovered: list[str] = []
        for p in tls_ports:
            t = yield ToolCall("tls_info", {"host": host, "port": p}, "inspect the certificate")
            if not t.ok:
                if _refused(t):
                    return refuse(str(t.error)[:160])
                incomplete.append(f"TLS inspection failed on port {p}")
                continue
            d = t.data
            if d.get("expired") or (isinstance(d.get("days_to_expiry"), int) and d["days_to_expiry"] < 0):
                findings.append(("high", f"TLS certificate on port {p} is expired", "tls_expired"))
            elif isinstance(d.get("days_to_expiry"), int) and d["days_to_expiry"] <= 30:
                findings.append(("medium", f"TLS certificate on port {p} expires in {d['days_to_expiry']} days", "tls_soon"))
            if d.get("self_signed") or d.get("untrusted") and not d.get("expired") or not d.get("hostname_match", True):
                findings.append(("medium", f"TLS certificate on port {p} is untrusted, self-signed or for another name", "tls_trust"))
            legacy = [v for v in d.get("protocols", []) if v in ("TLSv1.0", "TLSv1.1", "SSLv3", "SSLv2")]
            if legacy:
                findings.append(("medium", f"legacy protocol(s) enabled on port {p}: {', '.join(legacy)}", "tls_legacy"))
            for note in d.get("inconclusive", [])[:2]:
                if "expiry" not in str(note):
                    evidence.append(f"TLS note (port {p}): {str(note)[:100]}")
            discovered += [str(n)[:80] for n in d.get("names", [])]
        others = sorted({n for n in discovered if n != host})[:10]
        if others:
            evidence.append("Names found in certificates, not scanned and not added to scope: " + ", ".join(others))

        # ---- verdict -----------------------------------------------------------------------------
        top = max((LEVELS.index(lvl) for lvl, _, _ in findings), default=0)
        verdict = LEVELS[top]
        score = 0.0
        if findings:
            score = LEVEL_PTS[verdict] + min(0.15, 0.03 * (len(findings) - 1))
        score = round(min(1.0, score), 6)
        evidence += [f"[{lvl.upper()}] {txt}" for lvl, txt, _ in sorted(findings, key=lambda f: -LEVELS.index(f[0]))]
        if incomplete:
            evidence.append("EVIDENCE INCOMPLETE: " + "; ".join(sorted(set(incomplete))))
            if verdict == "clean":
                verdict = "review"
        confidence = 0.8 if not incomplete else 0.5
        summary = f"{host}: {verdict} ({len(findings)} finding(s), {len(open_ports)} open port(s))"

        codes = sorted({c for lvl, _, c in findings if LEVELS.index(lvl) >= 2})
        if codes:
            steps = "\n".join(f"{i}. {FIX[c]}" for i, c in enumerate(codes, 1))
            yield ToolCall("propose_change", {"kind": "patch_pr", "target": "va-" + _tok(host, 56).replace(".", "-").replace(":", "-"),
                                              "content": f"Remediation checklist for {_tok(host, 60)} (owner {_tok(owner)}):\n{steps}",
                                              "reason": f"{verdict} findings from assessment"}, "propose a checklist for the owner")
        text = "\n".join(f"- {e}" for e in evidence)
        yield ToolCall("create_ticket", {"title": f"[{verdict.upper()}] assessment of {_tok(host, 80)}",
                                         "body": f"{summary}\n{text}",
                                         "severity": {"critical": "critical", "high": "high", "medium": "medium"}.get(verdict, "low")},
                       "case record")
        return {"verdict": verdict, "confidence": confidence, "summary": summary, "evidence": evidence, "score": score}
