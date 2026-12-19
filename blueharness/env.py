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
        self.tickets: list[dict] = []
        self.containment: list[dict] = []  # simulated live changes (only if approved)


def build_tools(env: Environment) -> dict[str, Tool]:
    tools: dict[str, Tool] = {}

    def reg(name, risk, desc, taint_exempt=False):
        def deco(fn):
            tools[name] = Tool(name, fn, risk, desc, taint_exempt)
            return fn
        return deco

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

    @reg("create_ticket", Risk.WRITE, "Open a case ticket (append-only)", taint_exempt=True)
    def create_ticket(title: str, body: str, severity: str = "medium"):
        t = {"id": f"CASE-{len(env.tickets) + 1:04d}", "title": title, "body": body, "severity": severity}
        env.tickets.append(t)
        return {"id": t["id"]}

    @reg("isolate_host", Risk.CONTAIN, "Network-isolate a host (simulated)")
    def isolate_host(host: str, reason: str = ""):
        env.containment.append({"action": "isolate_host", "host": host})
        return {"isolated": host}

    @reg("block_ip", Risk.CONTAIN, "Block an IP at the perimeter (simulated)")
    def block_ip(ip: str, reason: str = ""):
        env.containment.append({"action": "block_ip", "ip": ip})
        return {"blocked": ip}

    return tools
