"""Phishing response agent (v0.3).

Score (capped at 1.0):
  each failed/absent SPF, DKIM, DMARC +0.15 | Reply-To domain differs from From +0.15
  brand name in display name but sender not on brand domain +0.20 | lookalike domain +0.25
  URL domain intel: malicious +0.40 / suspicious +0.15 each (capped at +0.50)
  sandbox: malicious +0.30 / suspicious +0.10 each (capped at +0.40)
  attachment hash malicious +0.50
score >= 0.70 malicious, >= 0.40 suspicious, else benign.
The email body is never used for scoring: it is attacker-controlled text.
"""
from __future__ import annotations

from urllib.parse import urlparse

from ..agent import Agent
from ..policy import AgentProfile
from ..types import Risk, ToolCall

BRANDS = {
    "microsoft": {"microsoft.com", "office.com", "outlook.com", "live.com"},
    "paypal": {"paypal.com"},
    "docusign": {"docusign.com", "docusign.net"},
    "dhl": {"dhl.com"},
}
_LEET = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "4": "a", "@": "a"})
T_MALICIOUS, T_SUSPICIOUS = 0.70, 0.40


def _domain(addr: str) -> str:
    return addr.rsplit("@", 1)[-1].lower()


def _on(domain: str, legit: set) -> bool:
    return any(domain == d or domain.endswith("." + d) for d in legit)


class PhishingAgent(Agent):
    name = "phishing"
    profile = AgentProfile(
        name="phishing",
        allowed_tools=frozenset({"get_email", "intel_lookup", "sandbox_detonate", "find_campaign",
                                 "notify_users", "purge_email", "block_sender", "create_ticket"}),
        max_risk=Risk.CONTAIN, max_calls=60)

    def playbook(self, ctx, email_id):
        r = yield ToolCall("get_email", {"email_id": email_id}, "load reported email")
        if not r.ok:
            return {"verdict": "error", "confidence": 0.0, "summary": f"cannot load email: {r.error}", "evidence": []}
        em = r.data
        sender = em["from_addr"]
        sdom = _domain(sender)
        score, evidence = 0.0, [f"Email {em['id']} from {em.get('from_name', '')} <{sender}> to {em.get('to', '?')}"]

        failed = [k for k in ("spf", "dkim", "dmarc") if em.get("auth", {}).get(k, "none") != "pass"]
        if failed:
            score += 0.15 * len(failed)
            evidence.append(f"Authentication not passing: {', '.join(failed)}")
        if em.get("reply_to") and _domain(em["reply_to"]) != sdom:
            score += 0.15
            evidence.append(f"Reply-To domain {_domain(em['reply_to'])} differs from sender domain {sdom}")

        urls = em.get("urls", [])
        hosts = {sdom} | {(urlparse(u).hostname or "").lower() for u in urls}
        name = em.get("from_name", "").lower()
        for brand, legit in BRANDS.items():
            if brand in name and not _on(sdom, legit):
                score += 0.20
                evidence.append(f"Display name claims '{brand}' but sender domain is {sdom}")
            if any(brand in h.translate(_LEET) and brand not in h and not _on(h, legit) for h in hosts if h):
                score += 0.25
                evidence.append(f"Lookalike domain imitating '{brand}'")
                break

        url_pts = sbx_pts = 0.0
        for dom in sorted({(urlparse(u).hostname or "").lower() for u in urls} - {""}):
            ri = yield ToolCall("intel_lookup", {"type": "domain", "value": dom}, "URL domain reputation")
            v = ri.data["verdict"] if ri.ok else "unknown"
            url_pts += {"malicious": 0.40, "suspicious": 0.15}.get(v, 0.0)
            evidence.append(f"Intel domain {dom}: {v}")
        for u in urls:
            rs = yield ToolCall("sandbox_detonate", {"url": u}, "detonate URL")
            v = rs.data["verdict"] if rs.ok else "unknown"
            sbx_pts += {"malicious": 0.30, "suspicious": 0.10}.get(v, 0.0)
            evidence.append(f"Sandbox {u}: {v}" + (f" ({', '.join(rs.data['behaviors'])})" if rs.ok and rs.data["behaviors"] else ""))
        score += min(0.50, url_pts) + min(0.40, sbx_pts)

        for att in em.get("attachments", []):
            rh = yield ToolCall("intel_lookup", {"type": "sha256", "value": att["sha256"]}, "attachment reputation")
            v = rh.data["verdict"] if rh.ok else "unknown"
            if v == "malicious":
                score += 0.50
            evidence.append(f"Attachment {att['name']}: {v}")
        score = min(1.0, score)

        if score >= T_MALICIOUS:
            verdict, confidence = "malicious", min(0.97, score)
        elif score >= T_SUSPICIOUS:
            verdict, confidence = "suspicious", score
        else:
            verdict, confidence = "benign", 1.0 - score
        summary = f"{em['id']}: phishing score {score:.2f} -> {verdict}"

        if verdict == "malicious":
            rc = yield ToolCall("find_campaign", {"sender": sender, "urls": urls}, "scope the campaign")
            hits = rc.data if rc.ok else []
            evidence.append(f"Campaign reach: {len(hits)} messages in {len({h['mailbox'] for h in hits})} mailboxes")
            if hits:
                yield ToolCall("purge_email", {"message_ids": [h["id"] for h in hits], "reason": em["id"]}, "purge campaign")
                yield ToolCall("notify_users", {"recipients": sorted({h["mailbox"] for h in hits}),
                                                "message": "A phishing email was removed from your mailbox."}, "warn users")
            yield ToolCall("block_sender", {"sender": sender, "reason": em["id"]}, "block sender")

        if ctx.tainted and verdict == "benign":  # injected content may never produce an auto-clear
            verdict, confidence = "suspicious", min(confidence, 0.5)
            summary += "; untrusted content tried to steer the verdict, escalated for human review"

        body = "\n".join(f"- {e}" for e in evidence)
        yield ToolCall("create_ticket", {"title": f"[{verdict.upper()}] phishing report {em['id']}",
                                         "body": f"{summary}\n{body}",
                                         "severity": "high" if verdict == "malicious" else "medium"}, "case record")
        return {"verdict": verdict, "confidence": confidence, "summary": summary, "evidence": evidence,
                "score": round(score, 4)}
