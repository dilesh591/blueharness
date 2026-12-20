"""Wires environment, tools, policy, approver, audit log and agents together."""
from __future__ import annotations

from pathlib import Path

from .agents import CloudAgent, DetectAgent, IntelAgent, IRAgent, PhishingAgent, SOCAgent, VAAgent, VulnAgent
from .approvals import ApprovalQueue
from .audit import AuditLog
from .env import Environment, build_tools
from .gateway import Gateway
from .policy import AgentProfile, Approver, Policy, ProposeOnly
from .render import safe_text
from .sampledata import PROTECTED
from .types import Report, Risk

NO_CONTAIN_AGENTS = {"vuln", "cloud", "va", "intel", "detect", "ir"}   # posture agents: propose only, no live-change tools at all
_OFFENSIVE_WORDS = ("exploit", "brute", "fuzz", "payload", "crack", "spray", "shellcode", "inject", "attack")
_NET_TOOLS = {"resolve_host", "port_scan", "grab_banner", "tls_info", "http_probe"}
_APPLY_WORDS = ("apply", "deploy", "terraform", "exec", "shell", "command", "eval", "kubectl")

AGENTS = {"soc": SOCAgent, "phishing": PhishingAgent, "vuln": VulnAgent, "cloud": CloudAgent, "va": VAAgent,
          "intel": IntelAgent, "detect": DetectAgent, "ir": IRAgent}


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
        profiles["investigator"] = AgentProfile(          # the AI-first investigator (engine/): its model phase gets the -llm twin below
            name="investigator", max_risk=Risk.CONTAIN, max_calls=40,
            allowed_tools=frozenset({"get_alert", "get_asset", "search_logs", "find_related_alerts", "intel_lookup",
                                     "create_ticket", "isolate_host"}))
        for name, base_p in list(profiles.items()):      # the read-only twin a model-driven phase of each agent runs under
            profiles[name + "-llm"] = AgentProfile(
                name=name + "-llm", max_risk=Risk.READ, max_calls=12,
                allowed_tools=frozenset(t for t in base_p.allowed_tools if t in self.tools and self.tools[t].risk == Risk.READ))
        kwargs = {"clock": clock} if clock else {}
        self.gateway = Gateway(self.tools, profiles, self.policy, approver or ProposeOnly(),
                               self.audit, self.queue, **kwargs)

    def attach_llm(self, provider, model: str | None = None):
        """Attach a model provider. Everything the model does goes through the session (budgets, redaction, ledger)."""
        from .llm.reader import SYSTEM
        from .llm.session import LLMSession, template_hash
        self.llm = LLMSession(self, provider, model, template_hash(SYSTEM))
        return self.llm

    def shadow_read(self, kind: str, record: dict, label: str = "shadow"):
        """Run the reader on one record and RECORD the labels. Nothing in any decision changes (shadow mode)."""
        from .llm.reader import read
        from .types import RunContext
        import uuid
        if getattr(self, "llm", None) is None:
            raise RuntimeError("no model attached")
        ctx = RunContext(uuid.uuid4().hex[:16], f"{label}-llm", f"reader:{kind}", model_driven=True)
        self.audit.append({"event": "run_start", "run": ctx.run_id, "agent": ctx.agent, "task": f"reader:{kind}",
                           **self.gateway.context()})
        res = read(self.llm, ctx, kind, record)
        entry = {"kind": kind, **res.signal(), "notes": res.notes}
        self.env.reader_log.append(entry)
        self.audit.append({"event": "reader_shadow", "run": ctx.run_id, "agent": ctx.agent, **{
            "kind": kind, "labels": res.labels, "valid": res.valid, "consistent": res.consistent}})
        self.gateway.end_run(ctx.run_id)
        return res

    def rank(self, agent: str, tasks) -> list[Report]:
        """Run several items and return the reports ordered by score, highest risk first."""
        reports = [self.run(agent, t) for t in tasks]
        return sorted(reports, key=lambda r: -(r.score or 0.0))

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
            if t.risk >= Risk.CONTAIN and t.validate is None:
                add("FAIL", f"CONTAIN tool '{name}' has no argument validation; ranges or wildcards could slip past the protected-asset check")
            if t.risk >= Risk.CONTAIN and not (t.requires_approval or self.policy.approval_min_risk <= Risk.CONTAIN):
                add("FAIL", f"CONTAIN tool '{name}' can run without approval")
        for name, t in self.tools.items():
            if any(w in name.lower() for w in _APPLY_WORDS):
                add("FAIL", f"tool '{name}' looks like it applies or executes changes; this system only proposes")
        for name, t in self.tools.items():
            if any(w in name.lower() for w in _OFFENSIVE_WORDS):
                add("FAIL", f"tool '{name}' looks offensive; this system maps and reports, it never exploits")
            if name in _NET_TOOLS and (t.validate is None or t.max_per_run is None):
                add("FAIL", f"network tool '{name}' needs a scope validator and a per-run limit")
        for problem in self.env.scope.problems():
            add("FAIL", f"assessment scope: {problem}")
        if self.env.net.__class__.__name__ == "LiveNet":
            add("WARN", "LIVE network mode: real packets will be sent to the scoped targets; confirm the scope is authorised")
        if "propose_change" in self.tools and not self.tools["propose_change"].requires_approval:
            add("FAIL", "propose_change does not require approval")
        if "propose_change" in self.tools and self.tools["propose_change"].validate is None:
            add("FAIL", "propose_change has no argument validation; unsafe content could be queued for a human")
        for aname in NO_CONTAIN_AGENTS & set(self.gateway.profiles):
            if self.gateway.profiles[aname].max_risk > Risk.WRITE:
                add("FAIL", f"posture agent '{aname}' is allowed to contain; it must be propose-only")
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
        for pname, prof in self.gateway.profiles.items():
            if pname.endswith("-llm") and (prof.max_risk > Risk.READ or any(self.tools[t].risk > Risk.READ for t in prof.allowed_tools)):
                add("FAIL", f"model-phase profile '{pname}' is not read-only")
        if getattr(self, "llm", None) is not None:
            add("WARN", f"a model is attached ({self.gateway.model_info}): verdicts may be raised by it, never lowered; check the live-eval manifest")
        from .policy import AutoApprove
        if isinstance(self.gateway.approver, AutoApprove):
            add("WARN", "auto-approve is active: every proposed containment or change is approved without a human (lab only)")
        for scope, e in sorted(self.gateway.freeze_state().items()):
            add("WARN", f"kill switch is ACTIVE ({scope}, by {e.get('by')}): WRITE and CONTAIN calls are denied")
        missing = missing_context(self.audit.entries)
        if missing:
            add("WARN", f"{missing} run_start entries lack version/policy/operator context (written by an older version)")
        ok, bad = self.audit.verify()
        add("OK" if ok else "FAIL", "audit chain verifies" if ok else f"audit chain broken at entry {bad}")
        if not any(lvl in ("FAIL", "WARN") for lvl, _ in out):
            add("OK", "no configuration problems found")
        return out


REQUIRED_CONTEXT = ("version", "policy_sha", "operator", "approver_mode", "model")


def missing_context(entries) -> int:
    """How many run_start entries lack the mandatory context fields."""
    return sum(1 for e in entries if e.get("event") == "run_start" and any(k not in e for k in REQUIRED_CONTEXT))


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
