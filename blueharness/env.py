"""Simulated environment and the tool set built on it.

Real connectors (SIEM, EDR, mail, ticketing) will implement the same tool functions in v0.8.
"""
from __future__ import annotations

import copy
import hashlib
import ipaddress
import re
import time
from datetime import datetime

from . import detection, hcl, sigma
from . import sampledata as sd
from .net import LiveNet, SimNet
from .scope import Scope
from .render import safe_block, safe_text
from .types import Risk, Tool


def _ts(e: dict) -> float:
    """Comparable timestamp from ISO strings (Z or offset) or epoch numbers; unparseable sorts first."""
    v = e.get("ts")
    try:
        if isinstance(v, (int, float)):
            return float(v)
        return datetime.fromisoformat(str(v).replace("Z", "+00:00")).timestamp()
    except (ValueError, OSError, OverflowError):
        return 0.0


def norm_indicator(kind: str, value) -> str:
    v = str(value).strip()
    return v.lower().rstrip(".") if kind in ("domain", "sha256") else v


FEED_MAX_AGE_HOURS = 48          # threat-intel older than this is treated as unavailable
INVENTORY_MAX_AGE_DAYS = 7       # a cloud record observed longer ago than this cannot be cleared


def _epoch(v):
    try:
        if isinstance(v, (int, float)) and not isinstance(v, bool):
            return float(v)
        return datetime.fromisoformat(str(v).replace("Z", "+00:00")).timestamp()
    except (ValueError, OSError, OverflowError):
        return None


class Environment:
    def __init__(self, scope: Scope | None = None, live: bool = False, clock=time.time):
        self.assets = copy.deepcopy(sd.ASSETS)
        self.intel = copy.deepcopy(sd.INTEL)
        self.alerts = copy.deepcopy(sd.ALERTS)
        self.logs = copy.deepcopy(sd.LOGS)
        self.emails = copy.deepcopy(sd.EMAILS)
        self.mailbox = copy.deepcopy(sd.MAILBOX)
        self.sandbox = copy.deepcopy(sd.SANDBOX)
        self.findings = copy.deepcopy(sd.FINDINGS)
        self.clock = clock
        self.synthetic = True        # every record here is lab data; a connector for real data must set this False
        self.reader_log: list[dict] = []
        self.vuln_intel = copy.deepcopy(sd.VULN_INTEL)
        self.intel_as_of = clock()               # the simulated feed counts as refreshed when the lab starts
        self.exceptions = copy.deepcopy(sd.EXCEPTIONS)
        self.cloud = copy.deepcopy(sd.CLOUD)
        self.scope = scope or Scope.from_dict(sd.SCOPE)
        self.probe_log: list[dict] = []          # every network operation, written before it happens
        self.service_cves = copy.deepcopy(sd.SERVICE_CVES)
        self.net_data = copy.deepcopy(sd.NET)
        self.net = LiveNet(self.scope, self.probe_log) if live else SimNet(self.scope, self.probe_log, self.net_data)
        self.corpus = {"positives": copy.deepcopy(sd.POSITIVES), "benign": copy.deepcopy(sd.BENIGN_LOGS)}
        self.reports = copy.deepcopy(sd.REPORTS)
        self.candidates: dict[str, dict] = {}        # detection-rule candidates (generated, never deployed)
        self.tickets: list[dict] = []
        self.change_proposals: list[dict] = []  # proposed fixes; nothing in this system ever applies them
        self.containment: list[dict] = []  # simulated live changes (only if approved)

    def apply(self, data: dict) -> "Environment":
        """Merge scenario data (used by the eval suite) into the environment."""
        if "intel_as_of" in data:
            self.intel_as_of = _epoch(data["intel_as_of"])      # None when unparseable: treated as stale
        self.exceptions.extend(copy.deepcopy(data.get("exceptions", [])))
        self.reports.update(copy.deepcopy(data.get("reports", {})))
        self.candidates.update(copy.deepcopy(data.get("candidates", {})))
        for tid, evs in data.get("corpus", {}).get("positives", {}).items():
            self.corpus["positives"].setdefault(tid, []).extend(copy.deepcopy(evs))
        self.corpus["benign"].extend(copy.deepcopy(data.get("corpus", {}).get("benign", [])))
        for key in ("assets", "alerts", "emails", "sandbox", "findings", "vuln_intel", "cloud"):
            getattr(self, key).update(copy.deepcopy(data.get(key, {})))
        for kind, entries in data.get("intel", {}).items():
            self.intel.setdefault(kind, {}).update(copy.deepcopy(entries))
        net = copy.deepcopy(data.get("net", {}))        # scenarios may add simulated hosts, never widen the scope
        self.net_data.setdefault("dns", {}).update(net.get("dns", {}))
        self.net_data.setdefault("hosts", {}).update(net.get("hosts", {}))
        self.logs.extend(copy.deepcopy(data.get("logs", [])))
        self.mailbox.extend(copy.deepcopy(data.get("mailbox", [])))
        return self


_HOST = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$")
_EMAIL = re.compile(r"^[A-Za-z0-9._%+'-]{1,64}@[A-Za-z0-9.-]{1,253}$")
_MSG_ID = re.compile(r"^[A-Za-z0-9._:<>@=+-]{1,128}$")


SEVERITIES = {"low", "medium", "high", "critical"}
TICKET_CAP = 10
_PRIVATE_NETS = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7")]
_LAB_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]   # stand in for the internet
_RESOLVERS = {"8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "149.112.112.112", "208.67.222.222", "208.67.220.220"}


_RESERVED_WORDS = {"all", "any", "none", "null", "nil", "everything", "every", "default", "localhost", "broadcast", "network"}


def _check_reason(reason):
    """`reason` is free text that lands in the audit log and in an approver's view: bound it."""
    if reason is None or reason == "":
        return
    if not isinstance(reason, str) or len(reason) > 200 or any(ord(c) < 32 or ord(c) == 127 for c in reason):
        raise ValueError("reason must be at most 200 plain characters on one line")


def _check_host(host, reason="", **_):
    """One concrete host name or IP: no wildcards, ranges, padding or decoration."""
    _check_reason(reason)
    if not isinstance(host, str) or not _HOST.match(host):
        raise ValueError("host must be a single plain host name or IP (no wildcards, spaces or ranges)")
    if host.lower() in _RESERVED_WORDS:
        raise ValueError("that word can mean 'every host' to a connector; name one host")
    if re.fullmatch(r"[0-9.]+", host) or ":" in host:
        _check_ip(host)


def _check_blockable_ip(ip, reason="", **_):
    """A perimeter block: everything _check_ip refuses, plus internal ranges, public resolvers and protected addresses.
    Blocking these would cut the organisation off from itself or from DNS, so a human must do it, not an agent."""
    _check_ip(ip, reason=reason)
    addr = ipaddress.ip_address(ip)
    if any(addr in n for n in _LAB_NETS):
        return
    if ip in _RESOLVERS or any(addr in n for n in _PRIVATE_NETS) or addr.is_private or ip == "10.0.0.10":
        raise ValueError("internal addresses and public resolvers are on the do-not-block list")


def _check_ip(ip, reason="", **_):
    """One canonical address. Ranges, wildcards, odd spellings and special addresses are refused."""
    _check_reason(reason)
    if not isinstance(ip, str):
        raise ValueError("ip must be text")
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        raise ValueError("ip must be one canonical address, not a range, wildcard or odd spelling") from None
    if str(addr) != ip or getattr(addr, "ipv4_mapped", None):
        raise ValueError("ip is not in canonical form")
    if addr.is_unspecified or addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_reserved:
        raise ValueError("special-purpose addresses are never blocked or isolated")


def _check_sender(sender, reason="", **_):
    _check_reason(reason)
    if not isinstance(sender, str) or not _EMAIL.match(sender) or "*" in sender:
        raise ValueError("sender must be one full address (no wildcards or whole-domain blocks)")


def _check_messages(message_ids, reason="", **_):
    _check_reason(reason)
    if not isinstance(message_ids, (list, tuple)) or not message_ids or not all(
            isinstance(m, str) and _MSG_ID.match(m) for m in message_ids):
        raise ValueError("message_ids must be a non-empty list of plain message ids")


def build_tools(env: Environment) -> dict[str, Tool]:
    tools: dict[str, Tool] = {}

    def reg(name, risk, desc, taint_exempt=False, requires_approval=False, target_args=None, validate=None,
            max_per_run=None, handle_fields=(), target_kinds=None):
        def deco(fn):
            tools[name] = Tool(name, fn, risk, desc, taint_exempt, requires_approval, target_args, validate, max_per_run,
                               handle_fields, target_kinds)
            return fn
        return deco

    # ---- READ -------------------------------------------------------------------------------
    SYS, LOGT = frozenset({"system", "inventory"}), frozenset({"system", "inventory", "log"})

    @reg("get_alert", Risk.READ, "Fetch a SIEM alert by id",
         handle_fields=(("host", "host", "system"), ("user", "user", "system")),
         target_kinds={"alert_id": ("alert", frozenset({"system"}))})
    def get_alert(alert_id: str):
        if alert_id not in env.alerts:
            raise KeyError(f"alert {alert_id} not found")
        return env.alerts[alert_id]

    @reg("get_asset", Risk.READ, "Asset owner, criticality and exposure", target_kinds={"host": ("host", LOGT)})
    def get_asset(host: str):
        if host not in env.assets:
            raise KeyError(f"asset {host} not found")
        return env.assets[host]

    @reg("intel_lookup", Risk.READ, "Reputation for an ip, domain or sha256")
    def intel_lookup(type: str, value: str):
        return env.intel.get(type, {}).get(norm_indicator(type, value), {"verdict": "unknown", "score": 0, "tags": []})

    @reg("search_logs", Risk.READ, "Search events by host or user; returns the NEWEST `limit` events, oldest first",
         handle_fields=(("[].host", "host", "log"), ("[].user", "user", "log"), ("[].details.target", "host", "log")),
         target_kinds={"host": ("host", LOGT), "user": ("user", LOGT)})
    def search_logs(host: str | None = None, user: str | None = None, limit: int = 2000):
        rows = [e for e in env.logs if isinstance(e, dict)  # malformed rows are skipped, not fatal
                and (host is None or e.get("host") == host) and (user is None or e.get("user") == user)]
        return sorted(rows, key=_ts)[-limit:]

    @reg("get_email", Risk.READ, "Fetch a reported email (headers, urls, attachments, body)")
    def get_email(email_id: str):
        if email_id not in env.emails:
            raise KeyError(f"email {email_id} not found")
        return env.emails[email_id]

    @reg("sandbox_detonate", Risk.READ, "Open a URL in an isolated sandbox (simulated)")
    def sandbox_detonate(url: str):
        return env.sandbox.get(url, {"verdict": "unknown", "behaviors": []})

    @reg("find_campaign", Risk.READ, "Find every delivered message from the same sender or with the same URLs")
    def find_campaign(sender: str | None, urls: list):
        return [{"id": m["id"], "mailbox": m["mailbox"]} for m in env.mailbox
                if (sender and m["from"] == sender) or set(m.get("urls", [])) & set(urls)]

    @reg("get_finding", Risk.READ, "Fetch a vulnerability scanner finding by id")
    def get_finding(finding_id: str):
        if finding_id not in env.findings:
            raise KeyError(f"finding {finding_id} not found")
        return env.findings[finding_id]

    def feed_age_hours():
        t = env.intel_as_of
        return None if t is None else max(0.0, (env.clock() - t) / 3600)

    @reg("vuln_intel", Risk.READ, "CVSS, CISA-KEV membership and EPSS for a CVE, plus the age of the feed")
    def vuln_intel(cve: str):
        rec = dict(env.vuln_intel.get(str(cve).strip().upper(), {"cvss": None, "kev": None, "epss": None}))
        age = feed_age_hours()
        rec["_feed_age_hours"] = age                       # always set here; a record cannot supply its own age
        rec["_feed_stale"] = age is None or age > FEED_MAX_AGE_HOURS
        return rec

    @reg("get_cloud_resource", Risk.READ, "Cloud resource configuration from the inventory, with record freshness")
    def get_cloud_resource(resource_id: str):
        if resource_id not in env.cloud:
            raise KeyError(f"cloud resource {resource_id} not found")
        rec = dict(env.cloud[resource_id])
        if "observed_at" not in rec:
            rec["_freshness"] = {"state": "absent"}
        else:
            t = _epoch(rec["observed_at"])
            if t is None:
                rec["_freshness"] = {"state": "unparseable"}
            else:
                age = (env.clock() - t) / 86400
                rec["_freshness"] = {"state": "stale" if age > INVENTORY_MAX_AGE_DAYS or age < -1 else "ok",
                                     "age_days": round(age, 1)}
        return rec

    @reg("get_exceptions", Risk.READ, "Approved, unexpired risk exceptions for a cloud resource (from the policy store)")
    def get_exceptions(resource_id: str):
        now, active, ignored = env.clock(), {}, []
        for ex in env.exceptions:
            if not isinstance(ex, dict) or ex.get("resource") != resource_id:
                continue
            code = str(ex.get("code", ""))
            exp = _epoch(ex.get("expires"))
            if not (ex.get("owner") and ex.get("approved_by") and code):
                ignored.append(f"exception for {code or '?'} ignored: owner, approver or code missing")
            elif exp is None or exp <= now:
                ignored.append(f"exception for {code} ignored: expired or invalid expiry")
            else:
                active[code] = {"owner": str(ex["owner"])[:60], "approved_by": str(ex["approved_by"])[:60],
                                "expires": str(ex.get("expires"))[:30]}
        return {"active": active, "ignored": ignored}

    # ---- WRITE ------------------------------------------------------------------------------
    def check_ticket(title=None, body=None, severity="medium", **_):
        if severity not in SEVERITIES:
            raise ValueError(f"severity must be one of {sorted(SEVERITIES)}")
        if not isinstance(title, str) or not isinstance(body, str) or len(title) > 400 or len(body) > 20_000:
            raise ValueError("ticket title and body must be text of reasonable size")

    @reg("create_ticket", Risk.WRITE, "Open a case ticket (append-only)", taint_exempt=True, validate=check_ticket,
         max_per_run=TICKET_CAP)
    def create_ticket(title: str, body: str, severity: str = "medium"):
        check_ticket(title, body, severity)
        title, body = safe_text(title, 200), safe_block(body)   # untrusted text must not forge ticket content
        key = hashlib.sha256((title + body).encode()).hexdigest()
        for old in env.tickets:   # idempotent: re-running the same investigation does not duplicate cases
            if old.get("key") == key:
                return {"id": old["id"], "duplicate": True}
        t = {"id": f"CASE-{len(env.tickets) + 1:04d}", "title": title, "body": body, "severity": severity, "key": key}
        env.tickets.append(t)
        return {"id": t["id"]}

    @reg("notify_users", Risk.WRITE, "Send a warning to affected users (simulated)", requires_approval=True)
    def notify_users(recipients: list, message: str):
        env.containment.append({"action": "notify_users", "recipients": list(recipients)})
        return {"notified": len(recipients)}

    def check_change(kind: str, target: str, content: str, reason: str = ""):
        """Validation shared by proposal time and execution time: unsafe content never reaches a human queue."""
        if kind not in ("terraform", "patch_pr", "sigma_rule"):
            raise ValueError(f"unknown change kind {kind!r}")
        if not isinstance(target, str) or not isinstance(content, str) or not isinstance(reason, str) or len(reason) > 500:
            raise ValueError("target, content and reason must be text (reason at most 500 characters)")
        hcl.ident(target.replace(".", "-").replace("_", "-")[:63] or "x")   # raises UnsafeValue (a ValueError)
        if kind == "terraform":
            problems = hcl.check(content)
            if problems:
                raise ValueError("rejected unsafe or invalid Terraform: " + "; ".join(problems[:3]))
        elif kind == "sigma_rule":
            problems = sigma.check_text(content) or detection.gate_text(
                content, env.logs, env.corpus["positives"], env.corpus["benign"])
            if problems:
                raise ValueError("rejected detection rule: " + "; ".join(problems[:3]))
        elif len(content) > 4000:
            raise ValueError("patch description too long")

    @reg("propose_change", Risk.WRITE,
         "Record a proposed fix (Terraform, a patch PR description or a detection rule) for human review. Never applied by this system.",
         requires_approval=True, validate=check_change)
    def propose_change(kind: str, target: str, content: str, reason: str = ""):
        check_change(kind, target, content, reason)   # last line of defence: whoever calls the tool
        if kind == "patch_pr":
            content = safe_block(content)
        key = hashlib.sha256(f"{kind}|{target}|{content}".encode()).hexdigest()
        for old in env.change_proposals:
            if old["key"] == key:
                return {"id": old["id"], "duplicate": True}
        item = {"id": f"CHG-{len(env.change_proposals) + 1:04d}", "kind": kind, "target": target,
                "content": content, "reason": safe_text(reason, 200), "status": "proposed",
                "applied": False, "key": key}
        env.change_proposals.append(item)
        return {"id": item["id"], "applied": False}

    # ---- CONTAIN ----------------------------------------------------------------------------
    @reg("isolate_host", Risk.CONTAIN, "Network-isolate a host (simulated)", target_args=("host",), validate=_check_host,
         target_kinds={"host": ("host", SYS)})
    def isolate_host(host: str, reason: str = ""):
        env.containment.append({"action": "isolate_host", "host": host})
        return {"isolated": host}

    @reg("block_ip", Risk.CONTAIN, "Block an IP at the perimeter (simulated)", target_args=("ip",), validate=_check_blockable_ip,
         target_kinds={"ip": ("ip", SYS)})
    def block_ip(ip: str, reason: str = ""):
        env.containment.append({"action": "block_ip", "ip": ip})
        return {"blocked": ip}

    @reg("purge_email", Risk.CONTAIN, "Delete messages from mailboxes (simulated)", target_args=("message_ids",), validate=_check_messages)
    def purge_email(message_ids: list, reason: str = ""):
        env.containment.append({"action": "purge_email", "message_ids": list(message_ids)})
        return {"purged": len(message_ids)}

    @reg("block_sender", Risk.CONTAIN, "Block a sender address at the mail gateway (simulated)", target_args=("sender",), validate=_check_sender)
    def block_sender(sender: str, reason: str = ""):
        env.containment.append({"action": "block_sender", "sender": sender})
        return {"blocked": sender}

    from .recon_tools import add_recon_tools
    add_recon_tools(env, reg)
    from .hunter_tools import add_hunter_tools
    add_hunter_tools(env, reg)
    return tools
