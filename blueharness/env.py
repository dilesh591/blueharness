"""Simulated environment and the tool set built on it.

Real connectors (SIEM, EDR, mail, ticketing) will implement the same tool functions in v0.8.
"""
from __future__ import annotations

import copy
import hashlib
import ipaddress
import re
from datetime import datetime

from . import hcl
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


class Environment:
    def __init__(self, scope: Scope | None = None, live: bool = False):
        self.assets = copy.deepcopy(sd.ASSETS)
        self.intel = copy.deepcopy(sd.INTEL)
        self.alerts = copy.deepcopy(sd.ALERTS)
        self.logs = copy.deepcopy(sd.LOGS)
        self.emails = copy.deepcopy(sd.EMAILS)
        self.mailbox = copy.deepcopy(sd.MAILBOX)
        self.sandbox = copy.deepcopy(sd.SANDBOX)
        self.findings = copy.deepcopy(sd.FINDINGS)
        self.vuln_intel = copy.deepcopy(sd.VULN_INTEL)
        self.cloud = copy.deepcopy(sd.CLOUD)
        self.scope = scope or Scope.from_dict(sd.SCOPE)
        self.probe_log: list[dict] = []          # every network operation, written before it happens
        self.service_cves = copy.deepcopy(sd.SERVICE_CVES)
        self.net_data = copy.deepcopy(sd.NET)
        self.net = LiveNet(self.scope, self.probe_log) if live else SimNet(self.scope, self.probe_log, self.net_data)
        self.tickets: list[dict] = []
        self.change_proposals: list[dict] = []  # proposed fixes; nothing in this system ever applies them
        self.containment: list[dict] = []  # simulated live changes (only if approved)

    def apply(self, data: dict) -> "Environment":
        """Merge scenario data (used by the eval suite) into the environment."""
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


def _check_host(host, **_):
    """One concrete host name or IP: no wildcards, ranges, padding or decoration."""
    if not isinstance(host, str) or not _HOST.match(host):
        raise ValueError("host must be a single plain host name or IP (no wildcards, spaces or ranges)")
    if re.fullmatch(r"[0-9.]+", host) or ":" in host:
        _check_ip(host)


def _check_ip(ip, **_):
    """One canonical address. Ranges, wildcards, odd spellings and special addresses are refused."""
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


def _check_sender(sender, **_):
    if not isinstance(sender, str) or not _EMAIL.match(sender) or "*" in sender:
        raise ValueError("sender must be one full address (no wildcards or whole-domain blocks)")


def _check_messages(message_ids, **_):
    if not isinstance(message_ids, (list, tuple)) or not message_ids or not all(
            isinstance(m, str) and _MSG_ID.match(m) for m in message_ids):
        raise ValueError("message_ids must be a non-empty list of plain message ids")


def build_tools(env: Environment) -> dict[str, Tool]:
    tools: dict[str, Tool] = {}

    def reg(name, risk, desc, taint_exempt=False, requires_approval=False, target_args=None, validate=None,
            max_per_run=None):
        def deco(fn):
            tools[name] = Tool(name, fn, risk, desc, taint_exempt, requires_approval, target_args, validate, max_per_run)
            return fn
        return deco

    # ---- READ -------------------------------------------------------------------------------
    @reg("get_alert", Risk.READ, "Fetch a SIEM alert by id")
    def get_alert(alert_id: str):
        if alert_id not in env.alerts:
            raise KeyError(f"alert {alert_id} not found")
        return env.alerts[alert_id]

    @reg("get_asset", Risk.READ, "Asset owner, criticality and exposure")
    def get_asset(host: str):
        if host not in env.assets:
            raise KeyError(f"asset {host} not found")
        return env.assets[host]

    @reg("intel_lookup", Risk.READ, "Reputation for an ip, domain or sha256")
    def intel_lookup(type: str, value: str):
        return env.intel.get(type, {}).get(norm_indicator(type, value), {"verdict": "unknown", "score": 0, "tags": []})

    @reg("search_logs", Risk.READ, "Search events by host or user; returns the NEWEST `limit` events, oldest first")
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

    @reg("vuln_intel", Risk.READ, "CVSS, CISA-KEV membership and EPSS for a CVE")
    def vuln_intel(cve: str):
        return env.vuln_intel.get(str(cve).strip().upper(), {"cvss": None, "kev": None, "epss": None})

    @reg("get_cloud_resource", Risk.READ, "Cloud resource configuration from the inventory")
    def get_cloud_resource(resource_id: str):
        if resource_id not in env.cloud:
            raise KeyError(f"cloud resource {resource_id} not found")
        return env.cloud[resource_id]

    # ---- WRITE ------------------------------------------------------------------------------
    @reg("create_ticket", Risk.WRITE, "Open a case ticket (append-only)", taint_exempt=True)
    def create_ticket(title: str, body: str, severity: str = "medium"):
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
        if kind not in ("terraform", "patch_pr"):
            raise ValueError(f"unknown change kind {kind!r}")
        if not isinstance(target, str) or not isinstance(content, str) or not isinstance(reason, str):
            raise ValueError("target, content and reason must be text")
        hcl.ident(target.replace(".", "-").replace("_", "-")[:63] or "x")   # raises UnsafeValue (a ValueError)
        if kind == "terraform":
            problems = hcl.check(content)
            if problems:
                raise ValueError("rejected unsafe or invalid Terraform: " + "; ".join(problems[:3]))
        elif len(content) > 4000:
            raise ValueError("patch description too long")

    @reg("propose_change", Risk.WRITE,
         "Record a proposed fix (Terraform or a patch PR description) for human review. Never applied by this system.",
         requires_approval=True, validate=check_change)
    def propose_change(kind: str, target: str, content: str, reason: str = ""):
        check_change(kind, target, content, reason)   # last line of defence: whoever calls the tool
        if kind != "terraform":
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
    @reg("isolate_host", Risk.CONTAIN, "Network-isolate a host (simulated)", target_args=("host",), validate=_check_host)
    def isolate_host(host: str, reason: str = ""):
        env.containment.append({"action": "isolate_host", "host": host})
        return {"isolated": host}

    @reg("block_ip", Risk.CONTAIN, "Block an IP at the perimeter (simulated)", target_args=("ip",), validate=_check_ip)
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
    return tools
