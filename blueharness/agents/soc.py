"""SOC tier-1 triage agent (v0.2).

Scoring is deliberately simple and documented so analysts can challenge it:
  malicious indicator +0.30, suspicious indicator +0.15 (each)
  each distinct ATT&CK technique seen on the host +0.08, capped at +0.30
score >= 0.85 -> contain (propose isolate/block), >= 0.45 -> escalate, else close.
"""
from __future__ import annotations

from ..agent import Agent
from ..attack import classify_events
from ..policy import AgentProfile
from ..types import Risk, ToolCall

W_MALICIOUS, W_SUSPICIOUS, W_TECHNIQUE, TECH_CAP = 0.30, 0.15, 0.08, 0.30
T_CONTAIN, T_ESCALATE = 0.85, 0.45


class SOCAgent(Agent):
    name = "soc"
    profile = AgentProfile(
        name="soc",
        allowed_tools=frozenset({"get_alert", "get_asset", "intel_lookup", "search_logs",
                                 "create_ticket", "isolate_host", "block_ip"}),
        max_risk=Risk.CONTAIN, max_calls=40)

    def playbook(self, ctx, alert_id):
        r = yield ToolCall("get_alert", {"alert_id": alert_id}, "load alert")
        if not r.ok:
            return {"verdict": "error", "confidence": 0.0, "summary": f"cannot load alert: {r.error}", "evidence": []}
        alert = r.data
        host = alert["host"]
        evidence = [f"Alert: {alert['title']} on {host} (severity {alert['severity']})"]

        ra = yield ToolCall("get_asset", {"host": host}, "asset context")
        asset = ra.data if ra.ok else {}
        if asset:
            evidence.append(f"Asset: criticality {asset['criticality']}, owner {asset['owner']}")

        score, bad_ips = 0.0, []
        for ind in alert.get("indicators", []):
            ri = yield ToolCall("intel_lookup", {"type": ind["type"], "value": ind["value"]}, "reputation")
            if not ri.ok:
                continue
            verdict = ri.data["verdict"]
            if verdict == "malicious":
                score += W_MALICIOUS
                if ind["type"] == "ip":
                    bad_ips.append(ind["value"])
            elif verdict == "suspicious":
                score += W_SUSPICIOUS
            evidence.append(f"Intel {ind['type']} {ind['value']}: {verdict}")

        rl = yield ToolCall("search_logs", {"host": host, "limit": 200}, "host activity")
        techniques = classify_events(rl.data) if rl.ok else []
        distinct = {t["technique"]: t for t in techniques}
        score += min(TECH_CAP, W_TECHNIQUE * len(distinct))
        for t in distinct.values():
            evidence.append(f"ATT&CK {t['technique']} {t['name']} ({t['tactic']}) at {t['ts']}")
        score = min(1.0, score)

        if score >= T_CONTAIN:
            verdict, confidence = "contain", min(0.97, score)
        elif score >= T_ESCALATE:
            verdict, confidence = "escalate", score
        else:
            verdict, confidence = "close", 1.0 - score

        summary = f"{alert['id']}: risk score {score:.2f} -> {verdict}"
        if verdict == "contain":
            ri = yield ToolCall("isolate_host", {"host": host, "reason": f"{alert['id']} score {score:.2f}"},
                                "containment proposal")
            if ri.status == "denied":
                verdict, summary = "escalate", summary + "; containment denied by policy, human decision required"
            for ip in bad_ips:
                yield ToolCall("block_ip", {"ip": ip, "reason": alert["id"]}, "block malicious IP")

        if ctx.tainted and verdict == "close":  # injected content may never produce an auto-close
            verdict, confidence = "escalate", min(confidence, 0.5)
            summary += "; untrusted content tried to steer the verdict, escalated for human review"

        body = "\n".join(f"- {e}" for e in evidence)
        yield ToolCall("create_ticket", {"title": f"[{verdict.upper()}] {alert['title']}",
                                         "body": f"{summary}\n{body}", "severity": alert["severity"]}, "case record")
        return {"verdict": verdict, "confidence": confidence, "summary": summary, "evidence": evidence,
                "score": round(score, 4)}
