"""Threat-intel agent: turn an UNTRUSTED threat report into candidate detection rules.

A report is attacker-influenced text. This agent never copies any of it into a rule or an action:
  * indicators come from iocs.extract (pure text parsing, with reasons for everything it refuses),
  * rules are generated from the curated rulebook; the report can only choose WHICH technique id or indicator,
    and both are re-checked by the tool against the report's own extraction,
  * nothing is blocked, fetched or deployed: candidates go to the `detect` agent, and any rule it accepts goes to a
    human as a proposal.
Verdicts: actionable (candidates created, evidence complete) | review (partial, rejected indicators, tainted or
incomplete) | empty (nothing usable found).
"""
from __future__ import annotations

from ..agent import Agent
from ..policy import AgentProfile
from ..rulebook import LADDER
from ..types import Risk, ToolCall

MAX_IOC_CANDIDATES = 12


class IntelAgent(Agent):
    name = "intel"
    profile = AgentProfile(
        name="intel",
        allowed_tools=frozenset({"get_report", "extract_iocs", "save_candidate", "create_ticket"}),
        max_risk=Risk.WRITE, max_calls=60)
    downgrade = {"actionable": "review"}

    def playbook(self, ctx, report_id):
        r = yield ToolCall("get_report", {"report_id": str(report_id)[:40]}, "load the report")
        if not r.ok:
            return {"verdict": "error", "confidence": 0.0, "summary": f"cannot load report: {r.error}", "evidence": []}
        x = yield ToolCall("extract_iocs", {"report_id": str(report_id)[:40]}, "extract indicators and techniques")
        if not x.ok or not isinstance(x.data, dict):
            return {"verdict": "review", "confidence": 0.0, "evidence": ["EVIDENCE INCOMPLETE: extraction failed"],
                    "summary": f"{report_id}: extraction failed; human review required"}
        data = x.data
        evidence = [f"Report {str(report_id)[:40]}: {len(data['candidates'])} indicator candidates, "
                    f"{len(data['rejected'])} rejected, {len(data['techniques'])} technique ids"]
        incomplete: list[str] = []
        if data.get("error"):
            incomplete.append(str(data["error"])[:80])
        if data.get("truncated"):
            incomplete.append("report was longer than the analysis limit and was cut")
        if data.get("oversized_tokens"):
            incomplete.append(f"{data['oversized_tokens']} oversized token(s) were skipped")
        if data.get("capped"):
            incomplete.append("indicator list hit the cap")

        saved: list[tuple[str, str, str]] = []
        for tid in data["techniques"]:
            if tid not in LADDER:
                evidence.append(f"Technique {tid}: no safe single-event rule template (needs a human or correlation)")
                continue
            s = yield ToolCall("save_candidate", {"report_id": str(report_id)[:40], "kind": "technique", "value": tid},
                               "generate a candidate rule from the curated template")
            if s.ok:
                saved.append((s.data["id"], "technique", tid))
            else:
                incomplete.append(f"candidate for {tid} could not be created")
        iocs = [c for c in data["candidates"] if c["type"] in ("ip", "domain")]
        for c in iocs[:MAX_IOC_CANDIDATES]:
            s = yield ToolCall("save_candidate", {"report_id": str(report_id)[:40], "kind": c["type"], "value": c["value"]},
                               "candidate rule for an accepted indicator")
            if s.ok:
                saved.append((s.data["id"], c["type"], c["value"]))
            else:
                incomplete.append(f"candidate for {c['type']} {c['value']} could not be created")
        if len(iocs) > MAX_IOC_CANDIDATES:
            incomplete.append(f"{len(iocs) - MAX_IOC_CANDIDATES} indicators beyond the cap were not processed")
        hashes = [c for c in data["candidates"] if c["type"] == "sha256"]
        if hashes:
            evidence.append(f"{len(hashes)} file hash(es) recorded for hunting only: the sample logs have no hash field to match")

        for cid, kind, value in saved:
            evidence.append(f"Candidate {cid}: {kind} {value}")
        for rj in data["rejected"][:20]:
            evidence.append(f"Rejected {rj['type']} {rj['value']}: {rj['reason']}")
        if incomplete:
            evidence.append("EVIDENCE INCOMPLETE: " + "; ".join(incomplete))

        unhandled = [t for t in data["techniques"] if t not in LADDER]
        if saved and not incomplete:
            verdict = "actionable"
        elif not saved and not data["rejected"] and not hashes and not incomplete and not unhandled:
            verdict = "empty"
        else:
            verdict = "review"
        summary = f"{str(report_id)[:40]}: {verdict} ({len(saved)} candidate rules, {len(data['rejected'])} indicators rejected)"
        body = "\n".join(f"- {e}" for e in evidence)
        yield ToolCall("create_ticket", {"title": f"[{verdict.upper()}] threat report {str(report_id)[:40]}",
                                         "body": f"{summary}\n{body}", "severity": "medium"}, "case record")
        return {"verdict": verdict, "confidence": 0.8 if not incomplete else 0.5, "summary": summary,
                "evidence": evidence, "score": None}
