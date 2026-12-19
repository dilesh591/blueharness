"""The gateway: the single choke point for every tool call."""
from __future__ import annotations

import hashlib
import json

from .audit import AuditLog
from .guard import scan_obj
from .policy import AgentProfile, Approver, Policy
from .types import Risk, RunContext, Tool, ToolCall, ToolResult


def _strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for v in value.values():
            yield from _strings(v)
    elif isinstance(value, (list, tuple, set)):
        for v in value:
            yield from _strings(v)


class Gateway:
    def __init__(self, tools: dict[str, Tool], profiles: dict[str, AgentProfile],
                 policy: Policy, approver: Approver, audit: AuditLog):
        self.tools = tools
        self.profiles = profiles
        self.policy = policy
        self.approver = approver
        self.audit = audit

    def _log(self, ctx: RunContext, event: str, call: ToolCall, **extra):
        self.audit.append({"event": event, "run": ctx.run_id, "agent": ctx.agent,
                           "tool": call.tool, "args": call.args, "reason": call.reason, **extra})

    def _deny(self, ctx: RunContext, call: ToolCall, why: str) -> ToolResult:
        ctx.denied.append({"tool": call.tool, "args": call.args, "reason": why})
        self._log(ctx, "denied", call, why=why)
        return ToolResult(False, error=why, status="denied")

    def call(self, ctx: RunContext, call: ToolCall) -> ToolResult:
        ctx.calls += 1
        profile = self.profiles.get(ctx.agent)
        if profile is None:
            return self._deny(ctx, call, f"unknown agent '{ctx.agent}'")
        if ctx.calls > profile.max_calls:
            return self._deny(ctx, call, "call budget exceeded")
        tool = self.tools.get(call.tool)
        if tool is None:
            return self._deny(ctx, call, f"unknown tool '{call.tool}'")
        if call.tool not in profile.allowed_tools:
            return self._deny(ctx, call, f"tool '{call.tool}' not allowed for agent '{ctx.agent}'")
        if tool.risk > profile.max_risk:
            return self._deny(ctx, call, f"risk {tool.risk.name} exceeds agent cap {profile.max_risk.name}")
        if tool.risk >= Risk.CONTAIN:
            for s in _strings(call.args):
                if self.policy.is_protected(s):
                    return self._deny(ctx, call, f"protected target '{s}' can never be contained")

        needs_approval = tool.requires_approval or tool.risk >= self.policy.approval_min_risk or (
            tool.risk >= Risk.WRITE and ctx.tainted and not tool.taint_exempt)
        if needs_approval:
            request = {"run": ctx.run_id, "agent": ctx.agent, "tool": call.tool, "args": call.args,
                       "reason": call.reason, "tainted": ctx.tainted, "taint_reasons": list(ctx.taint_reasons)}
            decision = self.approver.decide(request)
            if decision == "deny":
                return self._deny(ctx, call, "approver denied")
            if decision != "approve":
                ctx.proposed.append({"tool": call.tool, "args": call.args, "reason": call.reason})
                self._log(ctx, "proposed", call, tainted=ctx.tainted)
                return ToolResult(False, error="awaiting human approval", status="pending_approval")
            self._log(ctx, "approved", call, tainted=ctx.tainted)

        try:
            data = tool.fn(**call.args)
        except Exception as exc:  # tool failure must not crash the run
            self._log(ctx, "error", call, error=f"{type(exc).__name__}: {exc}")
            return ToolResult(False, error=f"{type(exc).__name__}: {exc}", status="error")

        findings = scan_obj(data)
        if findings:
            ctx.tainted = True
            reasons = [f"{call.tool}:{f.kind}" for f in findings]
            ctx.taint_reasons.extend(r for r in reasons if r not in ctx.taint_reasons)
            self._log(ctx, "taint", call, findings=[{"kind": f.kind, "snippet": f.snippet} for f in findings])
        if tool.risk >= Risk.WRITE:
            ctx.executed.append({"tool": call.tool, "args": call.args})
        digest = hashlib.sha256(json.dumps(data, sort_keys=True, default=str).encode()).hexdigest()[:16]
        self._log(ctx, "executed", call, result_sha=digest, tainted=bool(findings))
        return ToolResult(True, data=data, tainted=bool(findings))
