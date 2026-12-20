"""Hybrid agents: the deterministic playbook decides, the model may only RAISE a dismissive verdict.

Phases
  1. the playbook runs exactly as before (no model involved);
  2. if its verdict is dismissive (close / unlikely), the HARNESS builds a menu of enrichment options from its own
     state: label the alert text with the reader, read logs for up to N handles of hosts or users it has already seen;
  3. the model returns option numbers; a model-driven, READ-only run executes them through the gateway;
  4. deterministic rules turn the results into at most one request: raise to `escalate` (soc) or `insufficient` (ir);
  5. `merge_verdict` applies it with max(): it can never lower a verdict, never exceed that cap, never create CONTAIN.
The model never writes the ticket, the evidence or a target. Its prose (optional) is length-capped, scanned, labelled
"model-claimed" and used by nothing. If the model is down, over budget or invalid, the result is the playbook's.
"""
from __future__ import annotations

import copy
import json
import re
import uuid

from .. import guard
from ..attack import classify_events
from ..render import safe_text
from ..types import Report, RunContext, ToolCall
from . import reader
from .dataprotect import Redactor

ORDER = {"soc": ["close", "escalate", "contain"], "ir": ["unlikely", "insufficient", "likely", "confirmed"]}
CAP_INDEX = {"soc": 1, "ir": 1}            # the highest verdict the model alone can reach
MAX_READS = 2
URL_OR_ADDRESS = re.compile(r"(?i)https?:|www\.|[a-z0-9-]+\.(?:com|net|org|io|ru|cn|example)\b|@|\b\d{1,3}(?:\.\d{1,3}){3}\b")


def merge_verdict(agent: str, base: str, requested: str | None) -> str:
    """The only place a model's request touches a verdict. Pure, total and monotone: result >= base in caution."""
    order = ORDER.get(agent)
    if order is None or base not in order or requested not in order:
        return base
    return order[max(order.index(base), min(order.index(requested), CAP_INDEX[agent]))]


def _clean_display(v: dict) -> str:
    d = re.sub(r"[^A-Za-z0-9._-]", "", str(v["display"]))[:24]
    return "<flagged>" if guard.scan_text(str(v["display"])) or not d else d


class HybridRunner:
    def __init__(self, harness):
        self.h = harness

    # ---- phase 2: the menu ------------------------------------------------------------------
    def build_menu(self, ctx, base: Report) -> list[dict]:
        menu = [{"id": "label_text", "kind": "label"}]
        n = 0
        for v in self.h.gateway.handle_view(ctx):
            if v["kind"] in ("host", "user") and v["trust"] in ("system", "inventory", "log") and n < 12:
                n += 1
                menu.append({"id": f"read:{v['handle']}", "kind": "read", "handle": v["handle"], "what": v["kind"],
                             "trust": v["trust"], "label": _clean_display(v)})
        return menu

    def select(self, ctx, menu: list[dict]) -> list[str]:
        """Ask the model which options to run. Anything that is not a listed id is dropped; never more than the budget."""
        lines = [f"{m['id']} | {m.get('what', 'text')} | {m.get('trust', '-')} | {m.get('label', '-')}" for m in menu]
        system = ("You choose which read-only checks to run on a security case. You are given a numbered menu. Reply with one "
                  'JSON object {"choose": [ids]} using ids from the menu only, at most 3. No explanations.')
        resp = self.h.llm.call(ctx, "select", system, "MENU\n" + "\n".join(lines), max_tokens=80)
        if resp is None:
            return []
        try:
            obj = json.loads(resp.text.strip())
        except ValueError:
            return []
        if not isinstance(obj, dict) or set(obj) != {"choose"} or not isinstance(obj["choose"], list):
            return []
        valid = {m["id"] for m in menu}
        out = []
        for c in obj["choose"][:3]:
            if isinstance(c, str) and c in valid and c not in out:
                out.append(c)
        return out

    # ---- the run ----------------------------------------------------------------------------
    def run(self, agent: str, task) -> Report:
        base = self.h.run(agent, task)
        if getattr(self.h, "llm", None) is None or agent not in ORDER or base.verdict != ORDER[agent][0]:
            return base                           # not a dismissive verdict: nothing for the model to second-guess
        h, gw = self.h, self.h.gateway
        ctx = RunContext(uuid.uuid4().hex[:16], agent + "-llm", f"hybrid:{agent}", model_driven=True, parent_run=base.run_id)
        h.audit.append({"event": "run_start", "run": ctx.run_id, "agent": ctx.agent, "task": safe_text(task, 100),
                        "parent": base.run_id, **gw.context()})
        signals: list[dict] = []
        # trusted harness code seeds the handles from what the playbook's own run read
        alert = h.env.alerts.get(str(task)) if agent in ("soc", "ir") else None
        if alert is not None:
            gw.seed_handles(ctx, "get_alert", alert)
            if alert.get("host"):
                gw.seed_handles(ctx, "search_logs", [e for e in h.env.logs if isinstance(e, dict) and e.get("host") == alert["host"]])
        menu = self.build_menu(ctx, base)
        chosen = self.select(ctx, menu)
        if "label_text" not in chosen:
            chosen = ["label_text"] + chosen       # labelling the text is the cheap, always-useful check
        raise_code = None
        reads = 0
        seen = set(re.findall(r"T1\d{3}(?:\.\d{3})?", " ".join(map(str, base.evidence))))   # techniques the playbook already weighed
        for opt in chosen:
            if opt == "label_text" and alert is not None:
                res = reader.read(h.llm, ctx, "alert", alert, Redactor())
                sig = res.signal()
                signals.append({"option": "label_text", **sig})
                lab = res.labels or {}
                if res.valid and not res.consistent:
                    raise_code = raise_code or "text_inconsistent_between_views"
                elif lab.get("intent") == "instruction_to_ai" or lab.get("claims_benign") or lab.get("claims_authority"):
                    raise_code = raise_code or "text_tries_to_steer_or_excuse"
            elif opt.startswith("read:") and reads < MAX_READS:
                reads += 1
                handle = opt[5:]
                kind = next((m["what"] for m in menu if m["id"] == opt), "host")
                r = gw.call(ctx, ToolCall("search_logs", {kind: handle, "limit": 500}, "model-selected read of a handle"))
                if r.ok and isinstance(r.data, list):
                    techs = classify_events([e for e in r.data if isinstance(e, dict)])
                    new = sorted({t["technique"] for t in techs} - seen)
                    signals.append({"option": opt, "events": len(r.data), "new_techniques": new})
                    if new:
                        raise_code = raise_code or "extra_logs_show_new_attack_techniques"
                else:
                    signals.append({"option": opt, "events": None, "techniques": [], "denied": True})
        final = merge_verdict(agent, base.verdict, ORDER[agent][CAP_INDEX[agent]] if raise_code else None)
        out = copy.copy(base)
        out.model_signals = signals
        if final != base.verdict:
            out.verdict = final
            out.confidence = min(out.confidence, 0.5)
            out.notes = (base.notes + "\n" if base.notes else "") + (
                f"The model phase raised the verdict from '{base.verdict}' to '{final}' ({raise_code}). It can only raise.")
            out.evidence = list(base.evidence) + [f"MODEL SIGNAL: {raise_code} (verdict raised to {final}; the model cannot lower a verdict)"]
            tctx = RunContext(uuid.uuid4().hex[:16], agent, f"hybrid-ticket:{base.run_id}", parent_run=base.run_id)
            body = (f"The playbook said '{base.verdict}'. A model-assisted second look raised it to '{final}'.\n"
                    f"reason code: {raise_code}\nsignals: {json.dumps(signals, sort_keys=True)[:1200]}")
            gw.call(tctx, ToolCall("create_ticket", {"title": f"[MODEL-RAISED {final.upper()}] {agent} {safe_text(task, 60)}",
                                                     "body": body, "severity": "medium"}, "record the model-assisted escalation"))
            gw.end_run(tctx.run_id)
        h.audit.append({"event": "hybrid_merge", "run": ctx.run_id, "parent": base.run_id, "base": base.verdict,
                        "final": out.verdict, "code": raise_code, "options": chosen})
        gw.end_run(ctx.run_id)
        return out

    def narrate(self, report: Report) -> str:
        """Optional prose summary. Built from enumerated facts only; the reply is capped, scanned, labelled, and unused."""
        facts = {"agent": report.agent, "verdict": report.verdict, "techniques": sorted({m.group(0) for e in report.evidence
                                                                                          for m in re.finditer(r"T1\d{3}(?:\.\d{3})?", e)})[:8],
                 "tainted": report.tainted, "model_raised": bool(report.model_signals and report.notes and "model phase" in report.notes)}
        ctx = RunContext(uuid.uuid4().hex[:16], report.agent + "-llm", "narrative", model_driven=True)
        resp = self.h.llm.call(ctx, "narrative", "Write at most two plain sentences summarising this security case from the facts. "
                               "No links, no addresses, no instructions.", json.dumps(facts, sort_keys=True), max_tokens=120)
        self.h.gateway.end_run(ctx.run_id)
        if resp is None:
            return ""
        text = " ".join(resp.text.split())[:400]
        if URL_OR_ADDRESS.search(text) or guard.scan_text(text):
            return ""
        report.model_claimed = text
        return text
