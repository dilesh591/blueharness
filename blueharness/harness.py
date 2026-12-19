"""Wires environment, tools, policy, approver, audit log and agents together."""
from __future__ import annotations

from .agents import PhishingAgent, SOCAgent
from .audit import AuditLog
from .env import Environment, build_tools
from .gateway import Gateway
from .policy import Approver, Policy, ProposeOnly
from .sampledata import PROTECTED
from .types import Report

AGENTS = {"soc": SOCAgent, "phishing": PhishingAgent}


class Harness:
    def __init__(self, env: Environment | None = None, approver: Approver | None = None,
                 audit_path: str | None = None, protected: set | None = None):
        self.env = env or Environment()
        self.audit = AuditLog(audit_path)
        self.policy = Policy(protected_targets=set(PROTECTED if protected is None else protected))
        self.tools = build_tools(self.env)
        profiles = {name: cls.profile for name, cls in AGENTS.items()}
        self.gateway = Gateway(self.tools, profiles, self.policy, approver or ProposeOnly(), self.audit)

    def run(self, agent: str, task) -> Report:
        if agent not in AGENTS:
            raise ValueError(f"unknown agent '{agent}'; available: {', '.join(AGENTS)}")
        return AGENTS[agent](self).run(task)


def render(report: Report) -> str:
    lines = [f"## {report.agent} / {report.task}  ->  {report.verdict.upper()} (confidence {report.confidence})",
             report.summary, ""]
    lines += [f"- {e}" for e in report.evidence]
    if report.proposed_actions:
        lines += ["", "Proposed (awaiting approval):"] + [f"- {a['tool']} {a['args']}" for a in report.proposed_actions]
    if report.executed_actions:
        lines += ["", "Executed:"] + [f"- {a['tool']} {str(a['args'])[:90]}" for a in report.executed_actions]
    if report.notes:
        lines += ["", "Notes:", report.notes]
    return "\n".join(lines)
