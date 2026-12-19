"""The gateway: the single choke point for every tool call.

Security-relevant state (agent identity, call count, taint) is held HERE, keyed by run id. The RunContext
an agent receives is a reporting view: the gateway re-asserts its own values on every call, so an agent
(or an LLM adapter) that mutates ctx.agent / ctx.tainted / ctx.calls gains nothing.
"""
from __future__ import annotations

import hashlib
import json
import time

from .approvals import ApprovalQueue, args_sha
from .audit import AuditLog
from .guard import scan_obj
from .policy import AgentProfile, Approver, Policy
from .types import Risk, RunContext, Tool, ToolCall, ToolResult

TICKET_RESERVE = 5  # extra calls reserved for append-only case records, so exhaustion can never hide a case


def _strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for v in value.values():
            yield from _strings(v)
    elif isinstance(value, (list, tuple, set)):
        for v in value:
            yield from _strings(v)
    elif value is not None and not isinstance(value, (bool, int, float)):
        yield str(value)


def _digest(data) -> str:
    try:
        blob = json.dumps(data, sort_keys=True, default=str)
    except Exception:
        blob = repr(data)
    return hashlib.sha256(blob.encode("utf-8", "replace")).hexdigest()[:16]


class Gateway:
    def __init__(self, tools: dict[str, Tool], profiles: dict[str, AgentProfile], policy: Policy,
                 approver: Approver, audit: AuditLog, queue: ApprovalQueue | None = None, clock=time.time):
        self.tools = tools
        self.profiles = profiles
        self.policy = policy
        self.approver = approver
        self.audit = audit
        self.queue = queue or ApprovalQueue()
        self.clock = clock
        self._contain_times: list[float] = []   # when CONTAIN actions executed (gateway-wide)
        self._contain_by_run: dict[str, int] = {}
        self._runs: dict[str, dict] = {}        # authoritative per-run state

    # ---- helpers ---------------------------------------------------------------------------
    def _state(self, ctx: RunContext) -> dict:
        st = self._runs.get(ctx.run_id)
        if st is None:
            st = {"agent": ctx.agent, "calls": 0, "tainted": ctx.tainted, "reasons": list(ctx.taint_reasons)}
            self._runs[ctx.run_id] = st
        return st

    def _log(self, ctx: RunContext, event: str, call: ToolCall, **extra):
        self.audit.append({"event": event, "run": ctx.run_id, "agent": self._state(ctx)["agent"],
                           "tool": call.tool, "args": call.args, "reason": call.reason, **extra})

    def _deny(self, ctx: RunContext, call: ToolCall, why: str) -> ToolResult:
        ctx.denied.append({"tool": call.tool, "args": call.args, "reason": why})
        self._log(ctx, "denied", call, why=why)
        return ToolResult(False, error=why, status="denied")

    @staticmethod
    def _targets(tool: Tool, args: dict):
        if tool.target_args:
            return [s for k in tool.target_args for s in _strings(args.get(k))]
        return list(_strings(args))

    def _breaker(self, ctx: RunContext) -> str | None:
        now = self.clock()
        self._contain_times = [t for t in self._contain_times if now - t < 3600]
        if self._contain_by_run.get(ctx.run_id, 0) >= self.policy.max_contain_per_run:
            return f"circuit breaker: more than {self.policy.max_contain_per_run} containment actions in one run"
        if len(self._contain_times) >= self.policy.max_contain_per_hour:
            return f"circuit breaker: more than {self.policy.max_contain_per_hour} containment actions in one hour"
        return None

    # ---- entry points ----------------------------------------------------------------------
    def call(self, ctx: RunContext, call: ToolCall) -> ToolResult:
        return self._call(ctx, call, approved_by=None)

    def _call(self, ctx: RunContext, call: ToolCall, approved_by: str | None) -> ToolResult:
        st = self._state(ctx)
        if ctx.agent != st["agent"]:  # the agent tried to rewrite its own identity
            ctx.agent = st["agent"]
            call = ToolCall(call.tool if isinstance(call.tool, str) else "<malformed>", {}, "context tampering")
            return self._deny(ctx, call, "run context tampering detected: agent identity is fixed by the gateway")
        ctx.tainted, ctx.taint_reasons = st["tainted"], st["reasons"]   # re-assert gateway-held taint
        st["calls"] += 1
        ctx.calls = st["calls"]
        if not isinstance(call, ToolCall) or not isinstance(call.tool, str) or not isinstance(call.args, dict):
            return self._deny(ctx, ToolCall("<malformed>", {}, "malformed tool call"), "malformed tool call")

        profile = self.profiles.get(st["agent"])
        if profile is None:
            return self._deny(ctx, call, f"unknown agent '{st['agent']}'")
        tool = self.tools.get(call.tool)
        if tool is None:
            return self._deny(ctx, call, f"unknown tool '{call.tool}'")
        limit = profile.max_calls + (TICKET_RESERVE if tool.taint_exempt and tool.risk == Risk.WRITE else 0)
        if st["calls"] > limit:
            return self._deny(ctx, call, "call budget exceeded")
        if call.tool not in profile.allowed_tools:
            return self._deny(ctx, call, f"tool '{call.tool}' not allowed for agent '{st['agent']}'")
        if tool.risk > profile.max_risk:
            return self._deny(ctx, call, f"risk {tool.risk.name} exceeds agent cap {profile.max_risk.name}")
        if tool.risk >= Risk.CONTAIN:
            for s in self._targets(tool, call.args):
                if self.policy.is_protected(s):
                    return self._deny(ctx, call, f"protected target '{s}' can never be contained")
        if tool.risk >= Risk.CONTAIN or tool.requires_approval:
            for k, v in call.args.items():
                if isinstance(v, (list, tuple, set)) and len(v) > self.policy.max_batch:
                    return self._deny(ctx, call, f"batch too large: '{k}' has {len(v)} items "
                                                 f"(limit {self.policy.max_batch})")

        if tool.validate is not None:   # bad arguments are refused here, never queued for a human to approve
            try:
                tool.validate(**call.args)
            except Exception as exc:
                return self._deny(ctx, call, f"invalid arguments: {type(exc).__name__}: {str(exc)[:200]}")

        if tool.max_per_run is not None:   # rate limit per run, counted only for calls that passed validation
            used = st.setdefault("per_tool", {})
            if used.get(call.tool, 0) >= tool.max_per_run:
                return self._deny(ctx, call, f"tool '{call.tool}' is limited to {tool.max_per_run} calls per run")
            used[call.tool] = used.get(call.tool, 0) + 1

        # Containment ALWAYS needs a human; the policy knob can only make approval stricter, never looser.
        needs_approval = tool.requires_approval or tool.risk >= min(self.policy.approval_min_risk, Risk.CONTAIN) or (
            tool.risk >= Risk.WRITE and st["tainted"] and not tool.taint_exempt)
        if needs_approval and approved_by is None:
            if st.get("gated", 0) >= self.policy.max_proposals_per_run:   # counts auto-approved calls too
                return self._deny(ctx, call, f"too many proposals in one run (limit "
                                             f"{self.policy.max_proposals_per_run}); possible approval flooding")
            st["gated"] = st.get("gated", 0) + 1
            request = {"run": ctx.run_id, "agent": st["agent"], "tool": call.tool, "args": call.args,
                       "reason": call.reason, "tainted": st["tainted"], "taint_reasons": list(st["reasons"])}
            decision = self.approver.decide(request)
            if decision == "deny":
                return self._deny(ctx, call, "approver denied")
            if decision != "approve":
                if len(ctx.proposed) >= self.policy.max_proposals_per_run:
                    return self._deny(ctx, call, f"too many proposals in one run (limit "
                                                 f"{self.policy.max_proposals_per_run}); possible approval flooding")
                approval_id = self.queue.add({k: request[k] for k in
                                              ("run", "agent", "tool", "args", "reason", "tainted", "taint_reasons")})
                ctx.proposed.append({"tool": call.tool, "args": call.args, "reason": call.reason,
                                     "approval_id": approval_id})
                self._log(ctx, "proposed", call, tainted=st["tainted"], approval_id=approval_id,
                          args_sha=args_sha(call.args), at=self.clock())
                return ToolResult(False, error="awaiting human approval", status="pending_approval",
                                  approval_id=approval_id)
            self._log(ctx, "approved", call, tainted=st["tainted"], approved_by="auto-approver")
        elif needs_approval:
            self._log(ctx, "approved", call, tainted=st["tainted"], approved_by=approved_by)

        if tool.risk >= Risk.CONTAIN:
            why = self._breaker(ctx)
            if why:
                return self._deny(ctx, call, why)

        # Intent is logged BEFORE the action: if the audit write fails, the action never happens.
        self._log(ctx, "attempt", call, approved_by=approved_by)
        try:
            data = tool.fn(**call.args)
        except Exception as exc:  # tool failure must not crash the run
            self._log(ctx, "error", call, error=f"{type(exc).__name__}: {exc}")
            return ToolResult(False, error=f"{type(exc).__name__}: {exc}", status="error")

        if tool.risk >= Risk.CONTAIN:
            self._contain_times.append(self.clock())
            self._contain_by_run[ctx.run_id] = self._contain_by_run.get(ctx.run_id, 0) + 1
        if tool.risk >= Risk.WRITE:
            ctx.executed.append({"tool": call.tool, "args": call.args})
        findings = scan_obj(data)
        if findings:
            st["tainted"] = ctx.tainted = True
            reasons = [f"{call.tool}:{f.kind}" for f in findings]
            st["reasons"].extend(r for r in reasons if r not in st["reasons"])
            self._log(ctx, "taint", call, findings=[{"kind": f.kind, "snippet": f.snippet} for f in findings])
        self._log(ctx, "executed", call, result_sha=_digest(data), tainted=bool(findings), approved_by=approved_by)
        return ToolResult(True, data=data, tainted=bool(findings))

    # ---- human decisions on queued proposals -----------------------------------------------
    # ---- human decisions -------------------------------------------------------------------
    def _proposal(self, approval_id: str):
        """The hash-chained `proposed` entry: the only trusted record of what was proposed, by whom, when, tainted or not."""
        found = [e for e in self.audit.entries if e.get("event") == "proposed" and e.get("approval_id") == approval_id]
        return found[0] if found else None

    def _claim(self, approval_id: str, by: str, kind: str):
        """Decide ownership of a proposal in the audit log, not in the editable queue file.

        The first `approval_claimed` entry for an id wins. A second approve, a replay after the queue file was
        edited back to "pending", or an approve racing a reject from another process all lose and are refused.
        """
        self.audit._resync()
        if any(e.get("event") in ("approval_claimed", "approval_decided") and e.get("approval_id") == approval_id
               for e in self.audit.entries):
            raise ValueError(f"{approval_id} was already decided (per the audit log)")
        mine = self.audit.append({"event": "approval_claimed", "approval_id": approval_id, "by": by, "kind": kind})
        first = next(e for e in self.audit.entries
                     if e.get("event") == "approval_claimed" and e.get("approval_id") == approval_id)
        if first["seq"] != mine["seq"]:
            raise ValueError(f"{approval_id} was claimed by another decision first")

    def execute_approved(self, approval_id: str, by: str, note: str = "", acknowledge_taint: bool = False) -> ToolResult:
        """Run a queued proposal after a named human approves it. All other checks still apply.

        Trust comes from the audit log: taint, agent, tool, run, args and the proposal time are read from the
        `proposed` entry, never from the queue file, so editing the queue cannot skip an acknowledgement,
        extend the TTL, or replay an executed action.
        """
        it = self.queue.get(approval_id)
        if not by or not by.strip():
            raise ValueError("an approver identity is required")
        self.audit._resync()
        prop = self._proposal(approval_id)
        args = json.loads(json.dumps(it["args"]))
        if (prop is None or args_sha(args) != it["args_sha"] or prop.get("args") != args
                or prop.get("tool") != it["tool"] or prop.get("run") != it["run"]):
            self.audit.append({"event": "approval_rejected_integrity", "approval_id": approval_id, "by": by})
            raise ValueError(f"{approval_id} does not match the audit log (queue file tampered?)")
        if self.clock() - float(prop.get("at", 0)) > self.policy.approval_ttl_seconds:
            if it["status"] == "pending":
                self.queue.mark(approval_id, "expired", by, note)
            self.audit.append({"event": "approval_expired", "approval_id": approval_id, "by": by})
            raise ValueError(f"{approval_id} expired; re-run the investigation")
        tainted = bool(prop.get("tainted"))
        if tainted and not acknowledge_taint:
            raise ValueError(f"{approval_id} came from a run tainted by untrusted content; review the raw "
                             "evidence and pass acknowledge_taint=True to proceed")
        self._claim(approval_id, by.strip(), "approve")
        ctx = RunContext(run_id=prop["run"], agent=prop["agent"], task="(approved action)", tainted=tainted)
        res = self._call(ctx, ToolCall(prop["tool"], args, prop.get("reason", "")), approved_by=by.strip())
        self.queue.mark(approval_id, "executed" if res.ok else "failed", by, note)
        self.audit.append({"event": "approval_decided", "approval_id": approval_id, "decision": "approved",
                           "by": by, "note": note, "result": res.status})
        return res

    def reject(self, approval_id: str, by: str, note: str = ""):
        if not by or not by.strip():
            raise ValueError("an approver identity is required")
        self.queue.get(approval_id)
        self.audit._resync()
        if self._proposal(approval_id) is None:
            raise ValueError(f"{approval_id} has no matching proposal in the audit log")
        self._claim(approval_id, by.strip(), "reject")
        self.queue.mark(approval_id, "rejected", by, note)
        self.audit.append({"event": "approval_decided", "approval_id": approval_id, "decision": "rejected",
                           "by": by, "note": note})
