"""Agent base class: a playbook is a generator that yields ToolCalls and receives ToolResults."""
from __future__ import annotations

import uuid

from .guard import scan_text
from .policy import AgentProfile
from .types import Report, RunContext, ToolCall


class Agent:
    name = "base"
    profile: AgentProfile
    task_untrusted = False  # True if the task input itself comes from an untrusted source
    downgrade = {"close": "escalate", "benign": "suspicious"}  # what a tainted run may not auto-conclude

    def __init__(self, harness):
        self.h = harness

    def playbook(self, ctx: RunContext, task):  # pragma: no cover - interface
        raise NotImplementedError
        yield  # makes this a generator

    def run(self, task) -> Report:
        ctx = RunContext(run_id=uuid.uuid4().hex[:8], agent=self.name, task=str(task)[:200])
        audit = self.h.audit
        audit.append({"event": "run_start", "run": ctx.run_id, "agent": self.name, "task": ctx.task})
        if self.task_untrusted:
            found = scan_text(str(task))
            if found:
                ctx.tainted = True
                ctx.taint_reasons += [f"task:{f.kind}" for f in found]
                audit.append({"event": "taint", "run": ctx.run_id, "agent": self.name, "tool": "<task>",
                              "findings": [{"kind": f.kind, "snippet": f.snippet} for f in found]})
        out: dict = {}
        gen = self.playbook(ctx, task)
        try:
            call = next(gen)
            while True:
                call = gen.send(self.h.gateway.call(ctx, call))
        except StopIteration as stop:
            out = stop.value or {}
        except Exception as exc:  # a buggy playbook must not take down the harness
            out = {"verdict": "error", "confidence": 0.0, "summary": f"{type(exc).__name__}: {exc}", "evidence": []}

        verdict = out.get("verdict", "error")
        notes = []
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
        return report
