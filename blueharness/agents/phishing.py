"""Phishing response agent.

Score (capped at 1.0):
  each failed/absent SPF, DKIM, DMARC +0.15 | Reply-To domain differs from From +0.15
  brand name in display name but sender not on a brand domain +0.20
  lookalike: a sender/URL host that contains a brand (or its leetspeak form) but is not a brand domain +0.25
  URL/sender domain intel: malicious +0.40 / suspicious +0.15 each (capped at +0.50); unknown +0.10 each (cap +0.20)
  sandbox: malicious +0.30 / suspicious +0.10 each (capped at +0.40)
  attachment hash malicious +0.50 | unparseable URL or missing sender +0.15 each
score >= 0.70 malicious, >= 0.40 suspicious, else benign.

The email body is never used for scoring: it is attacker-controlled text.

Honest limits: "unknown" reputation is NOT treated as clean (it adds points and caps confidence), but without
domain-age or ownership data a fresh attacker domain with perfect SPF/DKIM/DMARC can still score benign.
Collateral control: the campaign sweep uses strong keys only (malicious URLs, and the sender only when its
domain is not known-clean), so a spoofed legitimate sender cannot get real mail purged.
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


def _domain(addr) -> str:
    return str(addr or "").rsplit("@", 1)[-1].strip().lower().rstrip(".")


def _host(url) -> str | None:
    """Hostname of a URL, or None if it cannot be parsed (a signal in itself, never a crash)."""
    try:
        h = urlparse(str(url)).hostname
    except ValueError:
        return None
    return h.lower().rstrip(".") if h else None


def _on(domain: str, legit: set) -> bool:
    return any(domain == d or domain.endswith("." + d) for d in legit)


class PhishingAgent(Agent):
    name = "phishing"
    profile = AgentProfile(
        name="phishing",
        allowed_tools=frozenset({"get_email", "intel_lookup", "sandbox_detonate", "find_campaign",
                                 "notify_users", "purge_email", "block_sender", "create_ticket"}),
        max_risk=Risk.CONTAIN, max_calls=80)

    def playbook(self, ctx, email_id):
        r = yield ToolCall("get_email", {"email_id": email_id}, "load reported email")
        if not r.ok:
            return {"verdict": "error", "confidence": 0.0, "summary": f"cannot load email: {r.error}", "evidence": []}
        em = r.data
        sender = str(em.get("from_addr") or "")
        sdom = _domain(sender)
        score = 0.0
        evidence = [f"Email {em.get('id', email_id)} from {em.get('from_name', '')} <{sender}> to {em.get('to', '?')}"]
        incomplete: list[str] = []

        if not sdom:
            score += 0.15
            evidence.append("Missing or unparseable sender address")
        failed = [k for k in ("spf", "dkim", "dmarc") if (em.get("auth") or {}).get(k, "none") != "pass"]
        if failed:
            score += 0.15 * len(failed)
            evidence.append(f"Authentication not passing: {', '.join(failed)}")
        if em.get("reply_to") and _domain(em["reply_to"]) != sdom:
            score += 0.15
            evidence.append(f"Reply-To domain {_domain(em['reply_to'])} differs from sender domain {sdom}")

        urls = [str(u) for u in (em.get("urls") or [])]
        url_hosts = {}
        for u in urls:
            h = _host(u)
            if h is None:
                score += 0.15
                evidence.append("Unparseable URL in message")
            else:
                url_hosts[u] = h
        hosts = ({sdom} | set(url_hosts.values())) - {""}

        name = str(em.get("from_name") or "").lower()
        lookalike = False
        for brand, legit in BRANDS.items():
            if brand in name and not _on(sdom, legit):
                score += 0.20
                evidence.append(f"Display name claims '{brand}' but sender domain is {sdom or 'missing'}")
            if not lookalike and any((brand in h or brand in h.translate(_LEET)) and not _on(h, legit) for h in hosts):
                lookalike = True
                score += 0.25
                evidence.append(f"Sender/URL domain imitates '{brand}' without being a {brand} domain")

        intel_pts, unknown_pts, sbx_pts = 0.0, 0.0, 0.0
        verdicts: dict[str, str] = {}
        for dom in sorted(hosts):
            ri = yield ToolCall("intel_lookup", {"type": "domain", "value": dom}, "domain reputation")
            if not ri.ok:
                incomplete.append(f"intel lookup failed for {dom}")
                continue
            v = verdicts[dom] = ri.data["verdict"]
            intel_pts += {"malicious": 0.40, "suspicious": 0.15}.get(v, 0.0)
            unknown_pts += 0.10 if v == "unknown" else 0.0
            evidence.append(f"Intel domain {dom}: {v}" + (" (no reputation data: unverified, not clean)" if v == "unknown" else ""))
        malicious_urls = []
        for u in urls:
            rs = yield ToolCall("sandbox_detonate", {"url": u}, "detonate URL")
            if not rs.ok:
                incomplete.append("sandbox unavailable")
                continue
            v = rs.data["verdict"]
            sbx_pts += {"malicious": 0.30, "suspicious": 0.10}.get(v, 0.0)
            if v == "malicious" or verdicts.get(url_hosts.get(u, ""), "") == "malicious":
                malicious_urls.append(u)
            evidence.append(f"Sandbox {u}: {v}" + (f" ({', '.join(rs.data['behaviors'])})" if rs.data["behaviors"] else ""))
        score += min(0.50, intel_pts) + min(0.20, unknown_pts) + min(0.40, sbx_pts)

        for att in em.get("attachments") or []:
            rh = yield ToolCall("intel_lookup", {"type": "sha256", "value": att.get("sha256", "")}, "attachment reputation")
            v = rh.data["verdict"] if rh.ok else "unknown"
            if not rh.ok:
                incomplete.append("attachment lookup failed")
            if v == "malicious":
                score += 0.50
            evidence.append(f"Attachment {att.get('name', '?')}: {v}")
        score = round(min(1.0, score), 6)

        if score >= T_MALICIOUS:
            verdict, confidence = "malicious", min(0.97, score)
        elif score >= T_SUSPICIOUS:
            verdict, confidence = "suspicious", score
        else:
            verdict, confidence = "benign", 1.0 - score
        summary = f"{em.get('id', email_id)}: phishing score {score:.2f} -> {verdict}"
        if verdict == "benign" and any(v == "unknown" for v in verdicts.values()):
            confidence = min(confidence, 0.7)
            summary += "; some domains have no reputation data, confidence capped"
        if incomplete:
            evidence.append("EVIDENCE INCOMPLETE: " + "; ".join(sorted(set(incomplete))))
            if verdict == "benign":
                verdict, confidence = "suspicious", min(confidence, 0.5)
                summary += "; evidence incomplete, not safe to clear"

        if verdict == "malicious":
            # Strong sweep keys only: malicious URLs, and the sender only if its domain is not known-clean.
            sweep_sender = sender if sender and verdicts.get(sdom) != "clean" else None
            rc = yield ToolCall("find_campaign", {"sender": sweep_sender, "urls": malicious_urls}, "scope the campaign")
            hits = rc.data if rc.ok else []
            if not sweep_sender:
                evidence.append(f"Sender domain {sdom} is known-clean (likely spoofed): sweep limited to malicious URLs")
            evidence.append(f"Campaign reach: {len(hits)} messages in {len({h['mailbox'] for h in hits})} mailboxes")
            if hits:
                yield ToolCall("purge_email", {"message_ids": [h["id"] for h in hits], "reason": str(em.get("id"))},
                               "purge campaign")
                yield ToolCall("notify_users", {"recipients": sorted({h["mailbox"] for h in hits}),
                                                "message": "A suspected phishing email was reported and is being handled."},
                               "warn users")
            if sweep_sender:
                yield ToolCall("block_sender", {"sender": sender, "reason": str(em.get("id"))}, "block sender")

        if ctx.tainted and verdict == "benign":  # injected content may never produce an auto-clear
            verdict, confidence = "suspicious", min(confidence, 0.5)
            summary += "; untrusted content tried to steer the verdict, escalated for human review"

        body = "\n".join(f"- {e}" for e in evidence)
        yield ToolCall("create_ticket", {"title": f"[{verdict.upper()}] phishing report {em.get('id', email_id)}",
                                         "body": f"{summary}\n{body}",
                                         "severity": "high" if verdict == "malicious" else "medium"}, "case record")
        return {"verdict": verdict, "confidence": confidence, "summary": summary, "evidence": evidence,
                "score": score}
