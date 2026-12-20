"""Incident-response copilot: a cross-source timeline, correlation, one bounded pivot and a draft report.

Rules that keep it honest:
  * every line of the report cites the evidence it came from: `FACT [E-xxxxxxxx]` is an event, `INFERENCE [E-...]`
    is something derived from an event (an ATT&CK mapping), `FACT [A-...]` is an alert. A claim with no source is
    not written.
  * report lines are built from fields (time, host, user, event type), never from free text in logs or alerts.
  * the pivot is grounded: only hosts named by an SMB connection event it already read, one hop, at most 3.
  * the agent cannot contain anything. It lists suggested next steps for a human or the SOC agent.
  * incomplete evidence (unparseable times, a possibly truncated log window, events with no detection logic, missing
    logs) can never produce `unlikely`.
Verdicts: confirmed | likely | unlikely | insufficient.
"""
from __future__ import annotations

from ..agent import Agent
from ..attack import classify_events, event_id, parse_ts, unmapped
from ..policy import AgentProfile
from ..types import Risk, ToolCall

LOG_LIMIT = 500
MAX_PIVOT = 3
MAX_TIMELINE_LINES = 40


class IRAgent(Agent):
    name = "ir"
    profile = AgentProfile(
        name="ir",
        allowed_tools=frozenset({"get_alert", "get_asset", "search_logs", "find_related_alerts", "create_ticket"}),
        max_risk=Risk.WRITE, max_calls=40)
    downgrade = {"unlikely": "insufficient"}

    def playbook(self, ctx, alert_id):
        a = yield ToolCall("get_alert", {"alert_id": str(alert_id)[:60]}, "load the alert")
        if not a.ok:
            return {"verdict": "error", "confidence": 0.0, "summary": f"cannot load alert: {a.error}", "evidence": []}
        alert = a.data
        aid, host, user = str(alert.get("id", alert_id))[:60], alert.get("host"), alert.get("user")
        incomplete: list[str] = []
        facts: list[str] = [f"FACT [A-{aid}] alert on host {str(host)[:60]}, user {str(user)[:60]}, severity {str(alert.get('severity'))[:20]}"]

        asset = yield ToolCall("get_asset", {"host": str(host)}, "asset context")
        if not asset.ok:
            incomplete.append("asset unknown")

        rel = yield ToolCall("find_related_alerts", {"host": host, "user": user}, "correlate alerts")
        related = [r for r in (rel.data if rel.ok else []) if r != aid]
        if not rel.ok:
            incomplete.append("related alerts could not be searched")
        for r in related[:10]:
            facts.append(f"FACT [A-{r}] related alert (same host or user)")

        events: dict[str, dict] = {}

        def merge(rows):
            for e in rows:
                if isinstance(e, dict):
                    events.setdefault(event_id(e), e)

        for kw in ({"host": host}, {"user": user} if user else None):
            if kw is None:
                continue
            lg = yield ToolCall("search_logs", dict(kw, limit=LOG_LIMIT), "events for the alert's host or user")
            if not lg.ok:
                incomplete.append(f"logs for {list(kw)[0]} unavailable")
                continue
            if len(lg.data) >= LOG_LIMIT:
                incomplete.append(f"log window for {list(kw)[0]} may be truncated at {LOG_LIMIT} events")
            merge(lg.data)

        # pivot: hosts named by SMB connections we already read (grounded), one hop, bounded
        seen_hosts = {str(host)}
        pivots = []
        for e in list(events.values()):
            t = (e.get("details") or {}).get("target") if e.get("event") == "smb_connection" else None
            if isinstance(t, str) and t and t not in seen_hosts and len(pivots) < MAX_PIVOT:
                seen_hosts.add(t)
                pivots.append((event_id(e), t))
        extra = sum(1 for e in events.values() if e.get("event") == "smb_connection"
                    and isinstance((e.get("details") or {}).get("target"), str)
                    and e["details"]["target"] not in seen_hosts)
        if extra:
            incomplete.append(f"{extra} further pivot target(s) beyond the limit of {MAX_PIVOT} were not examined")
        for src, t in pivots:
            pv = yield ToolCall("search_logs", {"host": t, "limit": LOG_LIMIT}, "one-hop pivot to a host named in an event")
            if pv.ok:
                merge(pv.data)
                facts.append(f"INFERENCE [{src}] lateral movement to {t[:60]}: its events were added to the timeline")
            else:
                incomplete.append(f"pivot host {t[:40]} logs unavailable")

        ordered = sorted(events.items(), key=lambda kv: (parse_ts(kv[1]) is None, parse_ts(kv[1]) or 0.0))
        bad_ts = [i for i, e in ordered if parse_ts(e) is None]
        if bad_ts:
            incomplete.append(f"{len(bad_ts)} event(s) have an unreadable timestamp and cannot be placed in the timeline")
        timeline = [e for _, e in ordered]
        techniques = classify_events([e for e in timeline if parse_ts(e) is not None])
        gaps = unmapped(timeline)
        if gaps:
            incomplete.append("events with no detection logic: " + ", ".join(gaps))
        if not timeline:
            incomplete.append("no log events found for this alert")

        lines = []
        for eid, e in ordered[:MAX_TIMELINE_LINES]:
            lines.append(f"FACT [{eid}] {str(e.get('ts'))[:25]} {str(e.get('host'))[:40]} {str(e.get('user'))[:30]} {str(e.get('event'))[:40]}")
        if len(ordered) > MAX_TIMELINE_LINES:
            lines.append(f"NOTE {len(ordered) - MAX_TIMELINE_LINES} more events are not listed; search the logs for the full set")
        by_ts = {(e.get("ts"), e.get("host"), e.get("event")): eid for eid, e in ordered}
        for t in techniques:
            src = by_ts.get((t["ts"], t["host"], t["event"]))
            if src:
                lines.append(f"INFERENCE [{src}] ATT&CK {t['technique']} {t['name']} ({t['tactic']})")
        distinct = {t["technique"] for t in techniques}
        tactics = {t["tactic"] for t in techniques}

        if len(distinct) >= 3 and len(tactics) >= 2:
            verdict = "confirmed"
        elif distinct:
            verdict = "likely"
        elif incomplete:
            verdict = "insufficient"
        else:
            verdict = "unlikely"
        score = round(min(1.0, 0.18 * len(distinct) + 0.05 * min(len(related), 4)), 6)

        evidence = facts + lines
        if incomplete:
            evidence.append("EVIDENCE INCOMPLETE: " + "; ".join(sorted(set(incomplete))))
        if verdict in ("confirmed", "likely") and host:
            evidence.append(f"SUGGESTION (human decision, not performed here): review containment of host {str(host)[:60]} "
                            "with the SOC agent and look at the pivot hosts above")
        n_alerts = 1 + len(related)
        summary = (f"{aid}: {verdict}; {len(distinct)} technique(s) across {len(tactics)} tactic(s); "
                   f"{len(timeline)} events, {n_alerts} alert(s) in this case")
        body = "\n".join(f"- {e}" for e in evidence)
        yield ToolCall("create_ticket", {"title": f"[CASE {verdict.upper()}] {n_alerts} alert(s) around {str(host)[:40]}",
                                         "body": f"{summary}\n{body}", "severity": "high" if verdict in ("confirmed", "likely") else "low"},
                       "one case record for all correlated alerts")
        return {"verdict": verdict, "confidence": 0.9 if not incomplete else 0.5, "summary": summary,
                "evidence": evidence, "score": score}
