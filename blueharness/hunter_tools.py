"""Tools for the threat-intel, detection and incident-response agents.

Nothing here touches the network. Report text is read and parsed in memory; rules are generated from templates and
checked by sigma.check; detection testing runs the harness's own evaluator. Writes are limited to an append-only
candidate store (taint-exempt, like tickets) and to propose_change, which a human must approve.
"""
from __future__ import annotations

import re

from . import detection, iocs, rulebook, sigma
from . import sampledata as sd
from .types import Risk

_ID = re.compile(r"^[A-Za-z0-9._-]{1,40}$")


def add_hunter_tools(env, reg):
    def protected_names() -> set:
        names = {str(p).lower() for p in sd.PROTECTED}
        names |= {h.lower() for h, a in env.assets.items() if isinstance(a, dict) and a.get("criticality") == "critical"}
        return names

    def check_id(report_id=None, candidate_id=None, **_):
        v = report_id if report_id is not None else candidate_id
        if not isinstance(v, str) or not _ID.match(v):
            raise ValueError("id must be 1-40 characters from A-Z a-z 0-9 . _ -")

    def check_save(report_id=None, kind=None, value=None, **_):
        check_id(report_id=report_id)
        if kind not in ("technique", "ip", "domain"):
            raise ValueError("kind must be technique, ip or domain")
        if not isinstance(value, str) or not 1 <= len(value) <= 120:
            raise ValueError("value must be 1-120 characters")

    @reg("get_report", Risk.READ, "Fetch a threat report (UNTRUSTED text)", validate=check_id, max_per_run=3)
    def get_report(report_id: str):
        if report_id not in env.reports:
            raise KeyError(f"report {report_id} not found")
        return env.reports[report_id]

    @reg("extract_iocs", Risk.READ, "Extract indicators and technique ids from a report; unsafe ones come back rejected",
         validate=check_id, max_per_run=3)
    def extract_iocs(report_id: str):
        if report_id not in env.reports:
            raise KeyError(f"report {report_id} not found")
        rec = env.reports[report_id]
        return iocs.extract(rec.get("body") if isinstance(rec, dict) else None, protected_names())

    @reg("save_candidate", Risk.WRITE, "Generate a candidate detection rule for a technique or indicator found in a report",
         taint_exempt=True, validate=check_save, max_per_run=20)
    def save_candidate(report_id: str, kind: str, value: str):
        check_save(report_id, kind, value)
        if report_id not in env.reports:
            raise KeyError(f"report {report_id} not found")
        found = iocs.extract(env.reports[report_id].get("body"), protected_names())
        if kind == "technique":
            tid = value.upper()
            if tid not in found["techniques"] or tid not in rulebook.LADDER:
                raise ValueError("technique is not mentioned in the report or has no safe rule template")
            rule, norm = rulebook.technique_rule(tid, 0), tid
        else:
            if not any(c["type"] == kind and c["value"] == value.lower() for c in found["candidates"]):
                raise ValueError("indicator was not accepted from this report")
            rule, norm = rulebook.ioc_rule(kind, value.lower()), value.lower()
        for old in env.candidates.values():
            if old["report"] == report_id and old["kind"] == kind and old["value"] == norm:
                return {"id": old["id"], "duplicate": True}
        cid = f"CAND-{len(env.candidates) + 1:04d}"
        env.candidates[cid] = {"id": cid, "report": report_id, "kind": kind, "value": norm, "stage": 0, "rule": rule}
        return {"id": cid, "duplicate": False}

    @reg("get_candidate", Risk.READ, "Fetch a candidate detection rule", validate=check_id, max_per_run=10)
    def get_candidate(candidate_id: str):
        if candidate_id not in env.candidates:
            raise KeyError(f"candidate {candidate_id} not found")
        c = env.candidates[candidate_id]
        return {k: c.get(k) for k in ("id", "report", "kind", "value", "stage")} | {
            "stages": rulebook.stages(c["value"]) if c.get("kind") == "technique" and c.get("value") in rulebook.LADDER else 1}

    @reg("test_rule", Risk.READ, "Test a candidate against incident and benign corpora (computed by the harness)",
         validate=check_id, max_per_run=12)
    def test_rule(candidate_id: str):
        if candidate_id not in env.candidates:
            raise KeyError(f"candidate {candidate_id} not found")
        return detection.evaluate(env.candidates[candidate_id], env.logs, env.corpus["positives"], env.corpus["benign"])

    @reg("refine_candidate", Risk.WRITE, "Move a technique candidate to the next, tighter template (closed set of edits)",
         taint_exempt=True, validate=check_id, max_per_run=6)
    def refine_candidate(candidate_id: str):
        c = env.candidates.get(candidate_id)
        if c is None:
            raise KeyError(f"candidate {candidate_id} not found")
        if c.get("kind") != "technique" or c.get("value") not in rulebook.LADDER:
            return {"stage": c.get("stage", 0), "refined": False, "exhausted": True}
        if c.get("rule") != rulebook.technique_rule(c["value"], c.get("stage", 0)):
            return {"stage": c.get("stage", 0), "refined": False, "exhausted": True,
                    "note": "the rule is not a curated template, so it is never replaced automatically"}
        nxt = c["stage"] + 1
        if nxt >= rulebook.stages(c["value"]):
            return {"stage": c["stage"], "refined": False, "exhausted": True}
        c["stage"], c["rule"] = nxt, rulebook.technique_rule(c["value"], nxt)
        return {"stage": nxt, "refined": True, "exhausted": nxt + 1 >= rulebook.stages(c["value"])}

    @reg("coverage_report", Risk.READ, "ATT&CK coverage: which techniques have an accepted rule proposal")
    def coverage_report():
        text = "\n".join(c.get("content", "") for c in env.change_proposals if c.get("kind") == "sigma_rule")
        rows = []
        for tid, name in sorted(rulebook.NAMES.items()):
            covered = f"attack.{tid.lower()}" in text
            rows.append({"technique": tid, "name": name, "has_template": True, "accepted_rule": covered,
                         "status": "covered" if covered else "template only (no accepted rule yet)"})
        rows.append({"technique": "T1110", "name": "Brute force", "has_template": False, "accepted_rule": False,
                     "status": "no template: needs correlation across events, not a single-event rule"})
        return rows

    _LOG = frozenset({"system", "inventory", "log"})

    @reg("find_related_alerts", Risk.READ, "Other alerts sharing a host, user or indicator value", max_per_run=6,
         handle_fields=(("[]", "alert", "system"),),
         target_kinds={"host": ("host", _LOG), "user": ("user", _LOG)})
    def find_related_alerts(host: str | None = None, user: str | None = None, indicator: str | None = None):
        out = []
        for aid, a in env.alerts.items():
            if not isinstance(a, dict):
                continue
            ind = {str(i.get("value", "")).lower() for i in a.get("indicators", []) if isinstance(i, dict)}
            if (host and a.get("host") == host) or (user and a.get("user") == user) or (indicator and indicator.lower() in ind):
                out.append(aid)
        return sorted(out)[:20]
