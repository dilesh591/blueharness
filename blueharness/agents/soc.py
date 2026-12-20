"""SOC tier-1 triage agent.

Scoring is deliberately simple and documented so analysts can challenge it:
  malicious indicator +0.30, suspicious indicator +0.15 (each DISTINCT indicator, normalised)
  each distinct ATT&CK technique seen on the host +0.08, capped at +0.30
score >= 0.85 -> contain (propose isolate/block), >= 0.45 -> escalate, else close.

Fail-closed rules (an item is never quietly dropped or cleared on incomplete evidence):
  - any denied/failed read marks the evidence INCOMPLETE; incomplete + close -> escalate
  - an unknown asset is never auto-containment material (we cannot check protection or owner) -> escalate
  - indicator lists are normalised, de-duplicated and capped; an oversized list is itself suspicious
  - the case record is always written (the gateway reserves budget for it)
"""
from __future__ import annotations

from ..agent import Agent
from ..attack import classify_events, unmapped
from ..env import norm_indicator
from ..policy import AgentProfile
from ..types import Risk, ToolCall

W_MALICIOUS, W_SUSPICIOUS, W_TECHNIQUE, TECH_CAP = 0.30, 0.15, 0.08, 0.30
T_CONTAIN, T_ESCALATE = 0.85, 0.45
MAX_INDICATORS = 20


class SOCAgent(Agent):
    name = "soc"
    profile = AgentProfile(
        name="soc",
        allowed_tools=frozenset({"get_alert", "get_asset", "intel_lookup", "search_logs",
                                 "create_ticket", "isolate_host", "block_ip"}),
        max_risk=Risk.CONTAIN, max_calls=60)

    def playbook(self, ctx, alert_id):
        r = yield ToolCall("get_alert", {"alert_id": alert_id}, "load alert")
        if not r.ok:
            return {"verdict": "error", "confidence": 0.0, "summary": f"cannot load alert: {r.error}", "evidence": []}
        alert = r.data
        host = alert["host"]
        evidence = [f"Alert: {alert['title']} on {host} (severity {alert['severity']})"]
        incomplete: list[str] = []

        ra = yield ToolCall("get_asset", {"host": host}, "asset context")
        asset = ra.data if ra.ok else {}
        if asset:
            evidence.append(f"Asset: criticality {asset['criticality']}, owner {asset['owner']}")
        else:
            incomplete.append("unknown asset")

        seen, indicators = set(), []
        for ind in alert.get("indicators", []):
            key = (ind["type"], norm_indicator(ind["type"], ind["value"]))
            if key not in seen:
                seen.add(key)
                indicators.append(key)
        if len(indicators) > MAX_INDICATORS:
            evidence.append(f"{len(indicators) - MAX_INDICATORS} indicators beyond the cap of {MAX_INDICATORS} were not analysed")
            incomplete.append("indicator list over cap")
            indicators = indicators[:MAX_INDICATORS]

        score, bad_ips = 0.0, []
        for itype, value in indicators:
            ri = yield ToolCall("intel_lookup", {"type": itype, "value": value}, "reputation")
            if not ri.ok:
                incomplete.append(f"intel lookup failed for {value}")
                continue
            verdict = ri.data["verdict"]
            if verdict == "malicious":
                score += W_MALICIOUS
                if itype == "ip":
                    bad_ips.append(value)
            elif verdict == "suspicious":
                score += W_SUSPICIOUS
            evidence.append(f"Intel {itype} {value}: {verdict}")

        rl = yield ToolCall("search_logs", {"host": host}, "host activity")
        if rl.ok:
            techniques = classify_events(rl.data)
            gaps = unmapped(rl.data)
            if gaps:
                incomplete.append("events with no detection logic: " + ", ".join(gaps))
        else:
            techniques = []
            incomplete.append("host logs unavailable")
        distinct = {t["technique"]: t for t in techniques}
        score += min(TECH_CAP, W_TECHNIQUE * len(distinct))
        for t in distinct.values():
            evidence.append(f"ATT&CK {t['technique']} {t['name']} ({t['tactic']}) at {t['ts']}")
        score = round(min(1.0, score), 6)  # rounding removes float noise at the thresholds (0.15 + 0.30 == 0.45)

        if score >= T_CONTAIN:
            verdict, confidence = "contain", min(0.97, score)
        elif score >= T_ESCALATE:
            verdict, confidence = "escalate", score
        else:
            verdict, confidence = "close", 1.0 - score
        summary = f"{alert['id']}: risk score {score:.2f} -> {verdict}"

        if incomplete:
            evidence.append("EVIDENCE INCOMPLETE: " + "; ".join(sorted(set(incomplete))))
        if verdict == "contain" and "unknown asset" in incomplete:
            verdict, confidence = "escalate", min(confidence, 0.5)
            summary += "; asset unknown, so protection and ownership cannot be checked: human decision required"
        elif verdict == "close" and str(alert.get("severity", "")).lower() in ("high", "critical"):
            verdict, confidence = "escalate", min(confidence, 0.5)
            summary += "; high-severity alert without corroborating evidence is not closed automatically"
        elif verdict == "close" and incomplete:
            verdict, confidence = "escalate", min(confidence, 0.5)
            summary += "; evidence incomplete, not safe to auto-close"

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
                "score": score}
