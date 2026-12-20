"""Test a candidate detection rule against corpora. This is the gate a rule must pass before a human sees it.

A rule is accepted only if ALL of these hold:
  valid          it is inside the supported subset (sigma.check)
  coverage       there are enough incident events it claims to cover (>= 2 for a technique, >= 1 for an indicator)
  recall         it fires on every one of them (including the evasion variants stored with the technique)
  precision      it fires on none of the benign corpus
  robustness     it fires on none of the altered benign copies (case changed, other host or user)
  not broad      it does not fire on more than half of everything
The numbers are computed here, by the harness, never by the agent that proposed the rule.
"""
from __future__ import annotations

import copy

from . import sigma
from .rulebook import matcher_key

MIN_POSITIVES = {"technique": 2, "ioc": 1}
MAX_HIT_RATE = 0.5


def mutate(events: list[dict]) -> list[dict]:
    """Altered copies of benign events: upper case, lower case, and a different host and user."""
    out = []
    for e in events:
        for how in ("upper", "lower", "moved"):
            c = copy.deepcopy(e)
            if how == "moved":
                c["host"], c["user"] = "WS-9999", "zed"
            else:
                f = str.upper if how == "upper" else str.lower
                if isinstance(c.get("details"), dict):
                    c["details"] = {k: (f(v) if isinstance(v, str) else v) for k, v in c["details"].items()}
            out.append(c)
    return out


def _matcher(rule):
    problems = sigma.check(rule)
    if problems:
        raise sigma.RuleError(problems[0])
    cond = sigma._parse_condition(rule["detection"]["condition"])
    sels = {n: s for n, s in rule["detection"].items() if n != "condition"}

    def fire(ev):
        return sigma._eval(cond, {n: sigma._selection_hits(s, ev) for n, s in sels.items()})
    return fire


def incident_events(kind: str, value: str, logs: list[dict], positives: dict) -> list[dict]:
    """Incident events an indicator rule must catch: every known incident event that contains the indicator."""
    event, field, mod = matcher_key(kind, value)
    pool = [e for e in logs if isinstance(e, dict)] + [e for evs in positives.values() for e in evs]
    out = []
    for e in pool:
        d = e.get("details") if isinstance(e.get("details"), dict) else {}
        got = str(d.get(field, "")).lower()
        if e.get("event") == event and ((got.endswith(value.lower())) if mod == "endswith" else got == value.lower()):
            out.append(e)
    return out


def evaluate(candidate: dict, logs: list[dict], positives: dict, benign: list[dict]) -> dict:
    """Metrics and a verdict for one candidate. Never raises on a hostile rule: it reports `valid: False`."""
    rule = candidate.get("rule")
    result = {"id": candidate.get("id"), "valid": False, "problems": [], "positives": 0, "recall": None,
              "benign_hits": None, "mutated_hits": None, "hit_rate": None, "accept": False, "reasons": [],
              "rule_text": None}
    try:
        fire = _matcher(rule)
        text = sigma.to_yaml(rule)
    except sigma.RuleError as exc:
        result["problems"] = [str(exc)[:200]]
        result["reasons"] = ["rule is outside the supported subset"]
        return result
    result["valid"], result["rule_text"] = True, text
    kind = candidate.get("kind")
    if kind == "technique":
        tags = rule["tags"]
        pos = [e for t in tags for e in positives.get(t.split(".", 1)[1].upper(), [])]
        need = MIN_POSITIVES["technique"]
    elif kind in ("ip", "domain"):
        pos = incident_events(kind, str(candidate.get("value", "")), logs, positives)
        need = MIN_POSITIVES["ioc"]
    else:
        pos, need = [], 99
    result["positives"] = len(pos)
    hits = sum(1 for e in pos if fire(e))
    result["recall"] = round(hits / len(pos), 4) if pos else None
    ben_hits = [e for e in benign if fire(e)]
    mut_hits = [e for e in mutate(benign) if fire(e)]
    everything = pos + benign
    result["benign_hits"], result["mutated_hits"] = len(ben_hits), len(mut_hits)
    result["hit_rate"] = round(sum(1 for e in everything if fire(e)) / len(everything), 4) if everything else None
    why = []
    if len(pos) < need:
        why.append(f"only {len(pos)} incident events to test against (need {need}): coverage cannot be shown")
    if pos and hits < len(pos):
        why.append(f"misses {len(pos) - hits} of {len(pos)} incident events (evasion or too narrow)")
    if ben_hits:
        why.append(f"fires on {len(ben_hits)} benign events (noisy)")
    if mut_hits:
        why.append(f"fires on {len(mut_hits)} altered benign events (brittle or noisy)")
    if result["hit_rate"] is not None and result["hit_rate"] > MAX_HIT_RATE:
        why.append("matches more than half of all events (too broad)")
    result["reasons"] = why
    result["accept"] = not why
    return result


def gate_text(text: str, logs: list[dict], positives: dict, benign: list[dict]) -> list[str]:
    """Reasons a rule TEXT must not be recorded as a proposal, whoever wrote it: the same tests the detection loop
    applies, enforced at the proposal tool so a hijacked planner cannot skip `test_rule`."""
    try:
        rule = sigma.from_yaml(text)
    except sigma.RuleError as exc:
        return [str(exc)]
    cand = {"id": "proposal", "rule": rule, "kind": "technique" if rule["tags"] != ["bh.ioc"] else "unknown", "value": None}
    res = evaluate(cand, logs, positives, benign)
    reasons = [r for r in res["reasons"] if not r.startswith("only ")]
    if rule["tags"] == ["bh.ioc"]:
        reasons = [r for r in reasons if "incident events" not in r]   # indicator coverage is judged by the loop
    return reasons
