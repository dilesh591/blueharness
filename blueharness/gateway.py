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
        self._runs: dict[str, dict] = {}        # authoritative per-run state

    # ---- helpers ---------------------------------------------------------------------------
    def _state(self, ctx: RunContext) -> dict:
        st = self._runs.get(ctx.run_id)
        if st is None:
            st = {"agent": ctx.agent, "calls": 0, "tainted": ctx.tainted, "reasons": list(ctx.taint_reasons),
                  "model_driven": bool(ctx.model_driven), "handles": {}, "by_value": {}}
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
        """Blast-radius limits, counted from the hash-chained audit log so every process sees the same history."""
        self.audit._resync()
        now = self.clock()
        done = [e for e in self.audit.entries if e.get("event") == "executed" and e.get("contain") is True]
        if sum(1 for e in done if e.get("run") == ctx.run_id) >= self.policy.max_contain_per_run:
            return f"circuit breaker: more than {self.policy.max_contain_per_run} containment actions in one run"
        if sum(1 for e in done if now - float(e.get("at", 0)) < 3600) >= self.policy.max_contain_per_hour:
            return f"circuit breaker: more than {self.policy.max_contain_per_hour} containment actions in one hour"
        return None

    # ---- kill switch -----------------------------------------------------------------------
    def freeze_state(self) -> dict:
        """Active freezes, replayed from the audit log: {scope: entry}. Scope is 'all', 'agent:<n>' or 'tool:<n>'."""
        self.audit._resync()
        active: dict[str, dict] = {}
        for e in self.audit.entries:
            if e.get("event") == "freeze":
                active[str(e.get("scope"))] = e
            elif e.get("event") == "unfreeze":
                if e.get("scope") == "everything":
                    active.clear()
                else:
                    active.pop(str(e.get("scope")), None)
        return active

    def freeze(self, by: str, scope: str = "all", reason: str = "") -> dict:
        if not by or not by.strip():
            raise ValueError("a named person is required to freeze")
        if scope != "all" and not (scope.startswith(("agent:", "tool:")) and len(scope) > 6):
            raise ValueError("scope must be 'all', 'agent:<name>' or 'tool:<name>'")
        return self.audit.append({"event": "freeze", "scope": scope, "by": by.strip(), "reason": reason[:200]})

    def unfreeze(self, by: str, scope: str = "all") -> dict:
        if not by or not by.strip():
            raise ValueError("a named person is required to unfreeze")
        return self.audit.append({"event": "unfreeze", "scope": scope, "by": by.strip()})

    def _frozen(self, agent: str, tool: str) -> str | None:
        active = self.freeze_state()
        for scope in ("all", f"agent:{agent}", f"tool:{tool}"):
            if scope in active:
                return f"kill switch active ({scope}, by {active[scope].get('by')}): only READ calls are allowed"
        return None

    def context(self) -> dict:
        """Facts recorded at the start of every run so an audit can say which code and policy made a decision."""
        import getpass
        import os as _os
        from . import __version__
        try:
            operator = getpass.getuser()
        except Exception:
            operator = _os.environ.get("USERNAME") or "unknown"
        pol = json.dumps({"protected": sorted(self.policy.protected_targets), "approval_min_risk": int(self.policy.approval_min_risk),
                          "contain_run": self.policy.max_contain_per_run, "contain_hour": self.policy.max_contain_per_hour,
                          "batch": self.policy.max_batch, "proposals": self.policy.max_proposals_per_run,
                          "ttl": self.policy.approval_ttl_seconds,
                          "profiles": {n: [sorted(p.allowed_tools), int(p.max_risk), p.max_calls]
                                       for n, p in sorted(self.profiles.items())}}, sort_keys=True)
        return {"version": __version__, "policy_sha": hashlib.sha256(pol.encode()).hexdigest()[:16],
                "operator": operator, "approver_mode": type(self.approver).__name__,
                "model": getattr(self, "model_info", None) or "none (deterministic playbook)"}

    def end_run(self, run_id: str):
        """Drop per-run state once a run is over; an approved action later gets a fresh, bounded state."""
        self._runs.pop(run_id, None)

    # ---- provenance handles ----------------------------------------------------------------
    MAX_HANDLES = 64

    @staticmethod
    def _extract(data, path: str):
        """Values at a simple path: 'host', 'details.target', '[].host' (every item of a list), '[]' (items themselves)."""
        cur = [data]
        for part in path.split("."):
            nxt = []
            for c in cur:
                if part == "[]":
                    if isinstance(c, list):
                        nxt.extend(c)
                elif part.endswith("[]"):
                    v = c.get(part[:-2]) if isinstance(c, dict) else None
                    if isinstance(v, list):
                        nxt.extend(v)
                elif isinstance(c, dict) and part in c:
                    nxt.append(c[part])
            cur = nxt
        return [v for v in cur if isinstance(v, str) and 0 < len(v) <= 200]

    def _issue_handles(self, st: dict, tool: Tool, data):
        """Give each value a result carries an opaque handle, labelled with where it came from and how far to trust it."""
        for path, kind, trust in tool.handle_fields:
            for v in self._extract(data, path):
                key = (kind, v, trust, tool.name)
                if key in st["by_value"] or len(st["handles"]) >= self.MAX_HANDLES:
                    continue
                hid = f"h:{kind}:{len(st['handles']) + 1}"
                st["handles"][hid] = {"kind": kind, "value": v, "trust": trust, "source": f"{tool.name}:{path}"}
                st["by_value"][key] = hid

    def seed_handles(self, ctx: RunContext, tool_name: str, data):
        """Trusted harness code (never a model) registers values it read earlier, so a model run can refer to them."""
        tool = self.tools.get(tool_name)
        if tool is not None:
            self._issue_handles(self._state(ctx), tool, data)

    def handle_view(self, ctx: RunContext) -> list[dict]:
        """What a model may see: handle, kind, trust class and a short display string. Never a way to forge a handle."""
        from .render import safe_text
        return [{"handle": h, "kind": v["kind"], "trust": v["trust"], "display": safe_text(v["value"], 60)}
                for h, v in self._state(ctx)["handles"].items()]

    def _resolve_handles(self, st: dict, tool: Tool, args: dict):
        """In a model-driven run every target argument must be a handle of an allowed kind and trust class."""
        if not tool.target_kinds:
            return args, None, None
        out, via = dict(args), {}
        if all(args.get(n) is None for n in tool.target_kinds):      # "no filter" would mean "everything"
            return None, None, "model-driven calls to this tool must name at least one handle"
        for name, (kind, allowed) in tool.target_kinds.items():
            if name not in args or args[name] is None:
                continue
            h = args[name]
            rec = st["handles"].get(h) if isinstance(h, str) else None
            if rec is None:
                return None, None, f"argument '{name}' must be a handle issued in this run (raw values are refused in model-driven runs)"
            if rec["kind"] != kind:
                return None, None, f"handle {h} is a {rec['kind']}, but '{name}' needs a {kind}"
            if rec["trust"] not in allowed:
                return None, None, f"handle {h} comes from a '{rec['trust']}' source, which '{name}' does not accept"
            out[name], via[name] = rec["value"], {"handle": h, "source": rec["source"], "trust": rec["trust"]}
        return out, via, None

    # ---- model-call budgets and the audit ledger --------------------------------------------
    def llm_gate(self, ctx: RunContext, input_chars: int, est_usd: float) -> str | None:
        """Why a model call must not happen now, or None. Every number is read from the audit log, so budgets are
        shared by every process and cannot be reset by starting a new one."""
        st = self._state(ctx)
        frozen = self._frozen(st["agent"], "llm")
        if frozen:
            return frozen.replace("only READ calls are allowed", "model calls are stopped")
        if input_chars > self.policy.llm_max_input_chars:
            return f"model input of {input_chars} characters exceeds the limit of {self.policy.llm_max_input_chars}"
        self.audit._resync()
        now = self.clock()
        calls = [e for e in self.audit.entries if e.get("event") == "llm_call"]
        mine = [e for e in calls if e.get("run") == ctx.run_id]
        if len(mine) >= self.policy.llm_max_calls_per_run:
            return f"model-call budget for this run is used up ({self.policy.llm_max_calls_per_run})"
        if sum(float(e.get("usd", 0)) for e in mine) + est_usd > self.policy.llm_max_usd_per_run:
            return "model spend limit for this run would be exceeded"
        if sum(float(e.get("usd", 0)) for e in calls if now - float(e.get("at", 0)) < 3600) + est_usd > self.policy.llm_max_usd_per_hour:
            return "model spend limit for the last hour would be exceeded"
        return None

    def record_llm_call(self, ctx: RunContext, **info):
        """Write one model call to the audit log: model, prompt hash, tokens, cost, latency, response hash."""
        keep = {k: v for k, v in info.items() if k in ("provider", "model", "prompt_sha", "response_sha", "tokens_in",
                                                        "tokens_out", "usd", "latency_ms", "purpose", "status")}
        return self.audit.append({"event": "llm_call", "run": ctx.run_id, "agent": self._state(ctx)["agent"],
                                  "at": self.clock(), **keep})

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
        if tool.risk >= Risk.WRITE:
            frozen = self._frozen(st["agent"], call.tool)
            if frozen:
                return self._deny(ctx, call, frozen)
        if tool.risk > profile.max_risk:
            return self._deny(ctx, call, f"risk {tool.risk.name} exceeds agent cap {profile.max_risk.name}")
        via = None
        if st["model_driven"]:
            # A model may read and may ask a human; only playbook code may propose containment or other approval-gated work.
            if tool.risk >= Risk.CONTAIN or tool.requires_approval:
                return self._deny(ctx, call, "model-driven runs cannot use containment or approval-gated tools")
            if tool.risk >= Risk.WRITE and not tool.taint_exempt:
                return self._deny(ctx, call, "model-driven runs are read-only apart from append-only records")
            resolved, via, why = self._resolve_handles(st, tool, call.args)
            if why:
                return self._deny(ctx, call, why)
            call = ToolCall(call.tool, resolved, str(call.reason)[:200])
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
        self._log(ctx, "attempt", call, approved_by=approved_by, **({"via_handles": via} if via else {}))
        try:
            data = tool.fn(**call.args)
        except Exception as exc:  # tool failure must not crash the run
            self._log(ctx, "error", call, error=f"{type(exc).__name__}: {exc}")
            return ToolResult(False, error=f"{type(exc).__name__}: {exc}", status="error")

        if tool.handle_fields and st["model_driven"]:
            self._issue_handles(st, tool, data)
        if tool.risk >= Risk.WRITE:
            ctx.executed.append({"tool": call.tool, "args": call.args})
        findings = scan_obj(data)
        if findings:
            st["tainted"] = ctx.tainted = True
            reasons = [f"{call.tool}:{f.kind}" for f in findings]
            st["reasons"].extend(r for r in reasons if r not in st["reasons"])
            self._log(ctx, "taint", call, findings=[{"kind": f.kind, "snippet": f.snippet} for f in findings])
        self._log(ctx, "executed", call, result_sha=_digest(data), tainted=bool(findings), approved_by=approved_by,
                  contain=tool.risk >= Risk.CONTAIN, at=self.clock())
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
        frozen = self._frozen(str(prop.get("agent")), str(prop.get("tool")))
        if frozen:
            raise ValueError(f"{approval_id} cannot run: {frozen}")
        tainted = bool(prop.get("tainted"))
        if tainted and not acknowledge_taint:
            raise ValueError(f"{approval_id} came from a run tainted by untrusted content; review the raw "
                             "evidence and pass acknowledge_taint=True to proceed")
        self._claim(approval_id, by.strip(), "approve")
        ctx = RunContext(run_id=prop["run"], agent=prop["agent"], task="(approved action)", tainted=tainted)
        try:
            res = self._call(ctx, ToolCall(prop["tool"], args, prop.get("reason", "")), approved_by=by.strip())
        finally:
            self.end_run(ctx.run_id)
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
