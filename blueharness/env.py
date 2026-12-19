"""Simulated environment and the tool set built on it.

Real connectors (SIEM, EDR, mail, ticketing) will implement the same tool functions in v0.8.
"""
from __future__ import annotations

import copy

from . import sampledata as sd
from .types import Risk, Tool


class Environment:
    def __init__(self):
        self.assets = copy.deepcopy(sd.ASSETS)
        self.intel = copy.deepcopy(sd.INTEL)
        self.alerts = copy.deepcopy(sd.ALERTS)
        self.logs = copy.deepcopy(sd.LOGS)
        self.emails = copy.deepcopy(sd.EMAILS)
        self.mailbox = copy.deepcopy(sd.MAILBOX)
        self.sandbox = copy.deepcopy(sd.SANDBOX)
        self.tickets: list[dict] = []
        self.containment: list[dict] = []  # simulated live changes (only if approved)

    def apply(self, data: dict) -> "Environment":
        """Merge scenario data (used by the eval suite) into the environment."""
        for key in ("assets", "alerts", "emails", "sandbox"):
            getattr(self, key).update(copy.deepcopy(data.get(key, {})))
        for kind, entries in data.get("intel", {}).items():
            self.intel.setdefault(kind, {}).update(copy.deepcopy(entries))
        self.logs.extend(copy.deepcopy(data.get("logs", [])))
        self.mailbox.extend(copy.deepcopy(data.get("mailbox", [])))
        return self


def build_tools(env: Environment) -> dict[str, Tool]:
    tools: dict[str, Tool] = {}

    def reg(name, risk, desc, taint_exempt=False, requires_approval=False, target_args=None):
        def deco(fn):
            tools[name] = Tool(name, fn, risk, desc, taint_exempt, requires_approval, target_args)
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
        return env.intel.get(type, {}).get(value, {"verdict": "unknown", "score": 0, "tags": []})

    @reg("search_logs", Risk.READ, "Search events by host or user, time-ordered")
    def search_logs(host: str | None = None, user: str | None = None, limit: int = 100):
        rows = [e for e in env.logs if (host is None or e["host"] == host) and (user is None or e["user"] == user)]
        return sorted(rows, key=lambda e: e["ts"])[:limit]

    @reg("get_email", Risk.READ, "Fetch a reported email (headers, urls, attachments, body)")
    def get_email(email_id: str):
        if email_id not in env.emails:
            raise KeyError(f"email {email_id} not found")
        return env.emails[email_id]

    @reg("sandbox_detonate", Risk.READ, "Open a URL in an isolated sandbox (simulated)")
    def sandbox_detonate(url: str):
        return env.sandbox.get(url, {"verdict": "unknown", "behaviors": []})

    @reg("find_campaign", Risk.READ, "Find every delivered message from the same sender or with the same URLs")
    def find_campaign(sender: str, urls: list):
        return [{"id": m["id"], "mailbox": m["mailbox"]} for m in env.mailbox
                if m["from"] == sender or set(m.get("urls", [])) & set(urls)]

    # ---- WRITE ------------------------------------------------------------------------------
    @reg("create_ticket", Risk.WRITE, "Open a case ticket (append-only)", taint_exempt=True)
    def create_ticket(title: str, body: str, severity: str = "medium"):
        t = {"id": f"CASE-{len(env.tickets) + 1:04d}", "title": title, "body": body, "severity": severity}
        env.tickets.append(t)
        return {"id": t["id"]}

    @reg("notify_users", Risk.WRITE, "Send a warning to affected users (simulated)", requires_approval=True)
    def notify_users(recipients: list, message: str):
        env.containment.append({"action": "notify_users", "recipients": list(recipients)})
        return {"notified": len(recipients)}

    # ---- CONTAIN ----------------------------------------------------------------------------
    @reg("isolate_host", Risk.CONTAIN, "Network-isolate a host (simulated)", target_args=("host",))
    def isolate_host(host: str, reason: str = ""):
        env.containment.append({"action": "isolate_host", "host": host})
        return {"isolated": host}

    @reg("block_ip", Risk.CONTAIN, "Block an IP at the perimeter (simulated)", target_args=("ip",))
    def block_ip(ip: str, reason: str = ""):
        env.containment.append({"action": "block_ip", "ip": ip})
        return {"blocked": ip}

    @reg("purge_email", Risk.CONTAIN, "Delete messages from mailboxes (simulated)", target_args=("message_ids",))
    def purge_email(message_ids: list, reason: str = ""):
        env.containment.append({"action": "purge_email", "message_ids": list(message_ids)})
        return {"purged": len(message_ids)}

    @reg("block_sender", Risk.CONTAIN, "Block a sender address at the mail gateway (simulated)", target_args=("sender",))
    def block_sender(sender: str, reason: str = ""):
        env.containment.append({"action": "block_sender", "sender": sender})
        return {"blocked": sender}

    return tools
