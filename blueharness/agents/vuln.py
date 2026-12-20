"""Vulnerability prioritisation agent.

Turns a scanner finding into a priority tier using signals that predict real risk, not CVSS alone.

  score = cvss/10 * 0.25                      severity of the flaw
        + 0.35 if the CVE is in CISA KEV       known exploited in the wild
        + epss * 0.30 (+0.10 if epss >= 0.5)   likelihood of exploitation soon
        + 0.15 if the asset is internet facing
        + 0.15 / 0.08 / 0.03 / 0  asset criticality critical / high / medium / low
  tiers: P0 >= 0.80, P1 >= 0.50, P2 >= 0.22, else P3

Floors (a score can never lower a tier below these):
  KEV and internet facing -> P0 | KEV -> P1 | CVSS >= 9.0 -> P2 | critical asset with CVSS >= 9.0 -> P1

Fail-closed: a finding whose CVE, CVSS, EPSS, KEV status or asset cannot be established is never dropped to P3.
Unknown asset => worst-case exposure is assumed. Scanner text (title, description, solution) is attacker-influenced
(banners, plugin output) and is never used for scoring or copied into proposals; only structured fields are.

The agent can only open a ticket and propose a fix. It has no containment tool and cannot apply anything.
"""
from __future__ import annotations

import math
import re

from ..agent import Agent
from ..policy import AgentProfile
from ..types import Risk, ToolCall

CRIT_W = {"critical": 0.15, "high": 0.08, "medium": 0.03, "low": 0.0}
T_P0, T_P1, T_P2 = 0.80, 0.50, 0.22
SLA = {"p0": "72 hours", "p1": "14 days", "p2": "60 days", "p3": "next maintenance window"}
SEVERITY = {"p0": "critical", "p1": "high", "p2": "medium", "p3": "low"}
RANK = {"p3": 0, "p2": 1, "p1": 2, "p0": 3}
_CVE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
_PKG = re.compile(r"[^A-Za-z0-9._+:~-]")


def _num(v, lo, hi):
    """Finite number clamped to [lo, hi], or None when it is missing, not numeric or not finite."""
    if isinstance(v, bool) or not isinstance(v, (int, float, str)):
        return None
    try:
        f = float(v)
    except ValueError:
        return None
    return min(hi, max(lo, f)) if math.isfinite(f) else None


def _tier(score: float) -> str:
    return "p0" if score >= T_P0 else "p1" if score >= T_P1 else "p2" if score >= T_P2 else "p3"


def _safe_token(v, limit=64) -> str:
    return _PKG.sub("", str(v))[:limit] or "unknown"


def priority(cvss, epss, kev, internet: bool, crit: str):
    """(score, tier, floored). Shared by the vulnerability and assessment agents so they rank identically."""
    score = ((cvss or 0.0) / 10 * 0.25) + (0.35 if kev else 0.0)
    e = epss or 0.0
    score += e * 0.30 + (0.10 if e >= 0.5 else 0.0)
    score += (0.15 if internet else 0.0) + CRIT_W.get(crit, CRIT_W["critical"])
    score = round(min(1.0, score), 6)
    tier = _tier(score)
    floor = "p3"
    if kev and internet:
        floor = "p0"
    elif kev:
        floor = "p1"
    elif cvss is not None and cvss >= 9.0:
        floor = "p1" if crit == "critical" else "p2"
    if RANK[floor] > RANK[tier]:
        return score, floor, True
    return score, tier, False


class VulnAgent(Agent):
    name = "vuln"
    profile = AgentProfile(
        name="vuln",
        allowed_tools=frozenset({"get_finding", "get_asset", "vuln_intel", "create_ticket", "propose_change"}),
        max_risk=Risk.WRITE, max_calls=30)
    downgrade = {"p3": "p2"}   # an untrusted-content run may never conclude the lowest tier

    def playbook(self, ctx, finding_id):
        r = yield ToolCall("get_finding", {"finding_id": finding_id}, "load finding")
        if not r.ok:
            return {"verdict": "error", "confidence": 0.0, "summary": f"cannot load finding: {r.error}", "evidence": []}
        f = r.data
        host = str(f.get("host") or "")
        cve = str(f.get("cve") or "").strip().upper()
        evidence = [f"Finding {f.get('id', finding_id)}: {_safe_token(f.get('package'))} {_safe_token(f.get('version'))} "
                    f"on {_safe_token(host)}"]
        incomplete: list[str] = []

        asset: dict = {}
        ra = yield ToolCall("get_asset", {"host": host}, "asset exposure and owner")
        if ra.ok and isinstance(ra.data, dict):
            asset = ra.data
        crit = str(asset.get("criticality", "")).lower()
        if not asset or crit not in CRIT_W:
            incomplete.append("asset unknown or has no valid criticality: worst case assumed")
            crit, internet, owner = "critical", True, "UNASSIGNED"
        else:
            internet = asset.get("internet_facing") is True
            owner = str(asset.get("owner") or "UNASSIGNED")
        evidence.append(f"Asset: criticality {crit}, {'internet facing' if internet else 'internal'}, owner {owner}")

        cvss = epss = None
        kev = None
        if _CVE.match(cve):
            ri = yield ToolCall("vuln_intel", {"cve": cve}, "CVSS, KEV and EPSS")
            if ri.ok and isinstance(ri.data, dict):
                cvss, epss = _num(ri.data.get("cvss"), 0, 10), _num(ri.data.get("epss"), 0, 1)
                kev = ri.data.get("kev") if isinstance(ri.data.get("kev"), bool) else None
                if ri.data.get("_feed_stale") is not False:
                    incomplete.append("threat-intel feed is stale or its age is unknown: KEV and EPSS cannot be trusted")
        else:
            incomplete.append("missing or malformed CVE id")
        for label, v in (("CVSS", cvss), ("EPSS", epss), ("KEV status", kev)):
            if v is None:
                incomplete.append(f"{label} unavailable")
        evidence.append(f"{cve or 'no CVE'}: CVSS {cvss}, EPSS {epss}, {'in CISA KEV' if kev else 'not in KEV' if kev is False else 'KEV unknown'}")

        score, tier, floored = priority(cvss, epss, kev, internet, crit)
        if floored:
            evidence.append(f"Floor rule raised the tier to {tier.upper()} (the weighted score alone gave a lower tier)")
        if incomplete and tier == "p3":
            tier = "p2"
            evidence.append("EVIDENCE INCOMPLETE: " + "; ".join(incomplete) + " (not safe to leave at P3)")
        elif incomplete:
            evidence.append("EVIDENCE INCOMPLETE: " + "; ".join(incomplete))

        confidence = 0.9 if not incomplete else 0.5
        summary = f"{f.get('id', finding_id)}: priority {tier.upper()} (score {score:.2f}), fix within {SLA[tier]}, owner {owner}"

        if tier in ("p0", "p1") and f.get("fixed_in"):
            body = (f"Upgrade {_safe_token(f.get('package'))} on {_safe_token(host)} from {_safe_token(f.get('version'))} "
                    f"to {_safe_token(f.get('fixed_in'))} to remediate {cve or 'the reported flaw'}. "
                    f"Owner: {owner}. Target: {SLA[tier]}.")
            yield ToolCall("propose_change", {"kind": "patch_pr", "target": _safe_token(f.get("id", finding_id)),
                                              "content": body, "reason": f"{tier.upper()} remediation"},
                           "propose fix for the owner to review")

        text = "\n".join(f"- {x}" for x in evidence)
        yield ToolCall("create_ticket", {"title": f"[{tier.upper()}] {cve or 'finding'} on {_safe_token(host)} for {owner}",
                                         "body": f"{summary}\n{text}", "severity": SEVERITY[tier]}, "case record")
        return {"verdict": tier, "confidence": confidence, "summary": summary, "evidence": evidence, "score": score}
