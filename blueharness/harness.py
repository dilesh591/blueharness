"""Wires environment, tools, policy, approver, audit log and agents together."""
from __future__ import annotations

from pathlib import Path

from .agents import PhishingAgent, SOCAgent
from .approvals import ApprovalQueue
from .audit import AuditLog
from .env import Environment, build_tools
from .gateway import Gateway
from .policy import Approver, Policy, ProposeOnly
from .render import safe_text
from .sampledata import PROTECTED
from .types import Report, Risk

AGENTS = {"soc": SOCAgent, "phishing": PhishingAgent}


class Harness:
    def __init__(self, env: Environment | None = None, approver: Approver | None = None,
                 audit_path: str | None = None, protected: set | None = None,
                 queue_path: str | None = None, policy: Policy | None = None, clock=None):
        self.env = env or Environment()
        self.audit = AuditLog(audit_path)
        if queue_path is None and audit_path:
            queue_path = str(Path(audit_path).with_name("approvals.json"))
        self.queue = ApprovalQueue(queue_path)
        base = set(PROTECTED if protected is None else protected)
        # Anything the asset inventory marks critical is protected automatically; the static list only adds to it.
        base |= {h for h, a in self.env.assets.items() if isinstance(a, dict) and a.get("criticality") == "critical"}
        self.policy = policy or Policy(protected_targets=base)
        self.tools = build_tools(self.env)
        profiles = {name: cls.profile for name, cls in AGENTS.items()}
        kwargs = {"clock": clock} if clock else {}
        self.gateway = Gateway(self.tools, profiles, self.policy, approver or ProposeOnly(),
                               self.audit, self.queue, **kwargs)

    def run(self, agent: str, task) -> Report:
        if agent not in AGENTS:
            raise ValueError(f"unknown agent '{agent}'; available: {', '.join(AGENTS)}")
        return AGENTS[agent](self).run(task)

    def approve(self, approval_id: str, by: str, note: str = "", acknowledge_taint: bool = False):
        return self.gateway.execute_approved(approval_id, by, note, acknowledge_taint)

    def reject(self, approval_id: str, by: str, note: str = ""):
        return self.gateway.reject(approval_id, by, note)

    def doctor(self) -> list[tuple[str, str]]:
        """Configuration invariants. Returns (level, message); level is OK, WARN or FAIL."""
        out: list[tuple[str, str]] = []
        add = lambda lvl, msg: out.append((lvl, msg))  # noqa: E731
        for name, t in self.tools.items():
            if t.risk >= Risk.CONTAIN and not t.target_args:
                add("FAIL", f"CONTAIN tool '{name}' has no target_args; protected-asset check would scan every argument")
            if t.risk >= Risk.CONTAIN and not (t.requires_approval or self.policy.approval_min_risk <= Risk.CONTAIN):
                add("FAIL", f"CONTAIN tool '{name}' can run without approval")
        for aname, p in self.gateway.profiles.items():
            for tn in p.allowed_tools:
                if tn not in self.tools:
                    add("FAIL", f"profile '{aname}' allows unknown tool '{tn}'")
                elif self.tools[tn].risk > p.max_risk:
                    add("WARN", f"profile '{aname}' lists '{tn}' but its risk cap blocks it")
        if not self.policy.protected_targets:
            add("FAIL", "no protected assets configured: domain controllers and executives are containable")
        if self.policy.approval_min_risk > Risk.CONTAIN:
            add("FAIL", "approval_min_risk is above CONTAIN: containment would run unattended")
        if self.policy.max_contain_per_run < 1 or self.policy.max_contain_per_hour < 1:
            add("FAIL", "circuit breaker limits must be at least 1")
        ok, bad = self.audit.verify()
        add("OK" if ok else "FAIL", "audit chain verifies" if ok else f"audit chain broken at entry {bad}")
        if not any(lvl in ("FAIL", "WARN") for lvl, _ in out):
            add("OK", "no configuration problems found")
        return out


def render(report: Report) -> str:
    s = safe_text
    lines = [f"## {report.agent} / {s(report.task, 80)}  ->  {report.verdict.upper()} (confidence {report.confidence})",
             s(report.summary, 300), ""]
    lines += [f"- {s(e, 200)}" for e in report.evidence]
    if report.proposed_actions:
        lines += ["", "Proposed (awaiting approval):"] + [
            f"- [{a.get('approval_id', '-')}] {a['tool']} {s(a['args'], 120)}" for a in report.proposed_actions]
    if report.executed_actions:
        lines += ["", "Executed:"] + [f"- {a['tool']} {s(a['args'], 90)}" for a in report.executed_actions]
    if report.notes:
        lines += ["", "Notes:", s(report.notes, 600)]
    return "\n".join(lines)
