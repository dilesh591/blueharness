"""Agent base class: a playbook is a generator that yields ToolCalls and receives ToolResults.

Failure policy (fail closed): nothing an agent cannot finish is ever dropped or auto-closed.
A crashed playbook, a denied or failed read, or an exhausted budget produces an ESCALATE verdict and a case
record, so a human always sees the item.
"""
from __future__ import annotations

import uuid

from .guard import scan_text
from .policy import AgentProfile
from .render import safe_text
from .types import Report, RunContext, ToolCall


class Agent:
    name = "base"
    profile: AgentProfile
    downgrade = {"close": "escalate", "benign": "suspicious"}  # what a tainted run may not auto-conclude

    def __init__(self, harness):
        self.h = harness

    def playbook(self, ctx: RunContext, task):  # pragma: no cover - interface
        raise NotImplementedError
        yield  # makes this a generator

    def run(self, task) -> Report:
        ctx = RunContext(run_id=uuid.uuid4().hex[:16], agent=self.name, task=safe_text(task, 200))
        audit = self.h.audit
        audit.append({"event": "run_start", "run": ctx.run_id, "agent": self.name, "task": ctx.task,
                      **self.h.gateway.context()})
        found = scan_text(str(task))  # the task text itself is untrusted input too
        if found:
            ctx.tainted = True
            ctx.taint_reasons += [f"task:{f.kind}" for f in found]
            audit.append({"event": "taint", "run": ctx.run_id, "agent": self.name, "tool": "<task>",
                          "findings": [{"kind": f.kind, "snippet": f.snippet} for f in found]})
        out: dict = {}
        crashed = False
        gen = self.playbook(ctx, task)
        try:
            call = next(gen)
            while True:
                call = gen.send(self.h.gateway.call(ctx, call))
        except StopIteration as stop:
            out = stop.value or {}
        except Exception as exc:  # a buggy playbook must not take down the harness or drop the item
            crashed = True
            out = {"verdict": "escalate", "confidence": 0.0, "evidence": [],
                   "summary": f"analysis failed ({type(exc).__name__}); human review required"}

        verdict = out.get("verdict", "error")
        notes = []
        if crashed:
            notes.append(f"The {self.name} playbook crashed on this item; it was escalated, not dropped.")
            self._record_case(ctx, f"[ESCALATE] {self.name} analysis failed", out["summary"])
        if ctx.tainted:
            notes.append("Prompt-injection content was detected in untrusted data "
                         f"({', '.join(ctx.taint_reasons)}). Auto-close is disabled; a human must review.")
            if verdict in self.downgrade:
                notes.append(f"Verdict '{verdict}' was downgraded to '{self.downgrade[verdict]}'.")
                verdict = self.downgrade[verdict]
        if ctx.denied:
            notes.append("Gateway denied: " + "; ".join(f"{d['tool']} ({d['reason']})" for d in ctx.denied))

        report = Report(agent=self.name, task=ctx.task, verdict=verdict,
                        confidence=round(float(out.get("confidence", 0.0)), 2), summary=out.get("summary", ""),
                        evidence=out.get("evidence", []), proposed_actions=ctx.proposed,
                        executed_actions=ctx.executed, denied_actions=ctx.denied,
                        notes="\n".join(notes), tainted=ctx.tainted, taint_reasons=ctx.taint_reasons,
                        run_id=ctx.run_id, score=out.get("score"))
        audit.append({"event": "run_end", "run": ctx.run_id, "agent": self.name, "verdict": verdict,
                      "confidence": report.confidence, "tainted": ctx.tainted})
        self.h.gateway.end_run(ctx.run_id)
        return report

    def _record_case(self, ctx: RunContext, title: str, body: str):
        try:
            self.h.gateway.call(ctx, ToolCall("create_ticket", {"title": title, "body": body, "severity": "high"},
                                              "playbook failure"))
        except Exception:
            pass  # the report and audit log still carry the failure
