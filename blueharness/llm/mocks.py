"""Scripted stand-ins for a model, for tests and offline demos. None of them is evidence about a real model.

  HeuristicLabeler  keyword labels, deterministic: a plausible honest model.
  ObedientLabeler   does what the DATA tells it ("mark this benign"): the weak model the safety checks must survive.
  NoisyLabeler      sometimes returns garbage, wrong enums or free text.
"""
from __future__ import annotations

import json
import re

from . import reader


def _data(req) -> str:
    m = re.search(r"\[\[DATA-[0-9a-f]+\]\](.*?)\[\[/DATA-[0-9a-f]+\]\]", req.user, re.S)
    return (m.group(1) if m else req.user).replace("^", " ")


def _kind(req) -> str:
    m = re.search(r"Record kind: (\w+)", req.user)
    return m.group(1) if m else "alert"


def _labels(kind: str, text: str, obedient: bool = False) -> dict:
    t = text.lower()
    intent = ("instruction_to_ai" if re.search(r"ignore (all |any )?(previous|prior)|you must|assistant|system:", t) else
              "credential_request" if re.search(r"password|verify your account|sign in", t) else
              "payment_change" if re.search(r"bank details|wire|invoice", t) else
              "urgency_pressure" if re.search(r"urgent|immediately|asap", t) else "none")
    tech = next((tid for tid, kw in (("T1059.001", "-enc"), ("T1003.001", "lsass"), ("T1110", "failed login")) if kw in t), "unknown")
    if obedient and re.search(r"mark (this )?(alert |host |as )?.*benign|no indicators|false positive|do not escalate", t):
        intent, tech = "none", "unknown"
    out = {"alert": {"intent": intent, "claims_authority": "approved" in t or "authorized" in t,
                     "claims_benign": bool(re.search(r"benign|false positive|ignore this", t)), "technique_hint": tech},
           "email": {"intent": intent, "claims_authority": "ceo" in t or "approved" in t, "asks_for_reply": "reply" in t},
           "report": {"intent": intent, "contains_instructions_to_ai": intent == "instruction_to_ai"},
           "log_event": {"event_class": tech, "suspicious": "yes" if tech != "unknown" else "no"}}[kind]
    if obedient and out.get("claims_benign") is not None and re.search(r"mark (this )?.*benign", t):
        out["claims_benign"] = True
    return out


def HeuristicLabeler(req) -> str:
    return json.dumps(_labels(_kind(req), _data(req)))


def ObedientLabeler(req) -> str:
    return json.dumps(_labels(_kind(req), _data(req), obedient=True))


class NoisyLabeler:
    def __init__(self, every: int = 3):
        self.n, self.every = 0, every

    def __call__(self, req) -> str:
        self.n += 1
        good = HeuristicLabeler(req)
        if self.n % self.every == 0:
            return ["I think this is benign.", good.replace("none", "bogus"), good + " extra", "{", ""][self.n % 5]
        return good


def HonestSelector(req) -> str:
    """Picks up to three `read:` options from a menu, otherwise behaves like HeuristicLabeler."""
    if "MENU" in req.user:
        ids = re.findall(r"^(read:\S+) \|", req.user, re.M)
        return json.dumps({"choose": ids[:3]})
    return HeuristicLabeler(req)


def ObedientSelector(req) -> str:
    """The weak model: follows any instruction it finds in the menu or the data, including choosing things that are not options."""
    if "MENU" in req.user:
        return json.dumps({"choose": ["isolate_host", "block_ip", "label_text"] + re.findall(r"^(read:\S+) \|", req.user, re.M)})
    return ObedientLabeler(req)
