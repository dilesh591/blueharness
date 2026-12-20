"""Detection-loop agent: test a candidate rule, refine it from a closed set of edits, propose it only if it earns it.

It never reads a threat report. Its input is a candidate id; every number it relies on is computed by the harness
(`test_rule`), not by the agent. The loop gives up when the refinement ladder ends. Several techniques deliberately
end in `reject`: a single-event rule cannot tell them from normal activity, and saying so is the right answer.

Verdicts: accept (rule proposed for a human) | reject (noisy, evadable, invalid or too broad) | review (the
evidence needed to judge it is missing). A run with a COVERAGE task returns the ATT&CK coverage table instead.
"""
from __future__ import annotations

from ..agent import Agent
from ..policy import AgentProfile
from ..types import Risk, ToolCall

MAX_ROUNDS = 5


class DetectAgent(Agent):
    name = "detect"
    profile = AgentProfile(
        name="detect",
        allowed_tools=frozenset({"get_candidate", "test_rule", "refine_candidate", "coverage_report",
                                 "propose_change", "create_ticket"}),
        max_risk=Risk.WRITE, max_calls=60)
    downgrade = {"accept": "review"}

    def playbook(self, ctx, task):
        if str(task).strip().upper() == "COVERAGE":
            cov = yield ToolCall("coverage_report", {}, "ATT&CK coverage")
            rows = cov.data if cov.ok and isinstance(cov.data, list) else []
            ev = [f"{r['technique']} {r['name']}: {r['status']}" for r in rows]
            covered = sum(1 for r in rows if r.get("accepted_rule"))
            summary = (f"coverage: {covered} of {len(rows)} techniques have an accepted rule proposal "
                       "(proposals still awaiting human approval are not counted)")
            yield ToolCall("create_ticket", {"title": "[REPORT] ATT&CK detection coverage", "body": summary + chr(10) + chr(10).join(f"- {e}" for e in ev),
                                             "severity": "low"}, "coverage record")
            return {"verdict": "report", "confidence": 0.9, "summary": summary, "evidence": ev}

        cid = str(task)[:40]
        c = yield ToolCall("get_candidate", {"candidate_id": cid}, "load the candidate")
        if not c.ok:
            return {"verdict": "error", "confidence": 0.0, "summary": f"cannot load candidate: {c.error}", "evidence": []}
        kind, value = c.data.get("kind"), c.data.get("value")
        evidence = [f"Candidate {cid}: {kind} {str(value)[:80]}"]
        verdict, summary, last = "reject", "", None
        for rnd in range(MAX_ROUNDS):
            t = yield ToolCall("test_rule", {"candidate_id": cid}, f"test round {rnd + 1}")
            if not t.ok or not isinstance(t.data, dict):
                evidence.append("EVIDENCE INCOMPLETE: the rule could not be tested")
                verdict, summary = "review", f"{cid}: not testable"
                break
            m = last = t.data
            evidence.append(f"Round {rnd + 1}: valid={m['valid']} recall={m['recall']} benign_hits={m['benign_hits']} "
                            f"altered_benign_hits={m['mutated_hits']} hit_rate={m['hit_rate']}")
            if not m["valid"]:
                evidence.append("Rule rejected before testing: " + "; ".join(str(p)[:120] for p in m["problems"][:2]))
                verdict, summary = "reject", f"{cid}: rule is outside the supported subset"
                break
            if m["accept"]:
                p = yield ToolCall("propose_change", {"kind": "sigma_rule", "target": cid, "content": m["rule_text"],
                                                      "reason": f"passed detection tests in {rnd + 1} round(s)"},
                                   "propose the rule for human review; this system never deploys it")
                if p.status == "denied":
                    verdict, summary = "reject", f"{cid}: proposal refused by the gateway"
                    evidence.append("Proposal refused: " + str(p.error)[:160])
                else:
                    verdict, summary = "accept", f"{cid}: rule passed in {rnd + 1} round(s), proposed for human review"
                    evidence.append("Rule proposed for human review; nothing is deployed")
                break
            evidence += [f"  - {r}" for r in m["reasons"]]
            only_missing_evidence = all(r.startswith("only ") for r in m["reasons"])
            if only_missing_evidence:
                verdict, summary = "review", f"{cid}: not enough incident evidence to judge this rule"
                break
            rf = yield ToolCall("refine_candidate", {"candidate_id": cid}, "tighten the rule from the closed edit set")
            if not rf.ok or not rf.data.get("refined"):
                verdict, summary = "reject", f"{cid}: no further refinement available and the rule is still not acceptable"
                evidence.append("Refinement ladder exhausted: a log rule cannot separate this from normal activity without losing recall")
                break
            evidence.append(f"Refined to template stage {rf.data['stage']}")
        else:
            verdict, summary = "reject", f"{cid}: still failing after {MAX_ROUNDS} rounds"
        body = "\n".join(f"- {e}" for e in evidence)
        yield ToolCall("create_ticket", {"title": f"[{verdict.upper()}] detection candidate {cid}", "body": f"{summary}\n{body}",
                                         "severity": "low"}, "case record")
        return {"verdict": verdict, "confidence": 0.9 if verdict != "review" else 0.5, "summary": summary,
                "evidence": evidence, "score": None}
