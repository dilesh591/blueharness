"""Agent profiles, protected assets, blast-radius limits and approvers."""
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field

from .types import Risk


@dataclass
class AgentProfile:
    name: str
    allowed_tools: frozenset
    max_risk: Risk = Risk.READ
    max_calls: int = 40


_INVISIBLE = re.compile(r"[​-‏‪-‮⁠-⁩﻿­]")


def _norm(value: str) -> str:
    return _INVISIBLE.sub("", unicodedata.normalize("NFKC", str(value))).strip().lower().rstrip(".")


@dataclass
class Policy:
    protected_targets: set = field(default_factory=set)  # never containable, even if approved (aliases allowed)
    approval_min_risk: Risk = Risk.CONTAIN
    max_contain_per_run: int = 3        # blast-radius circuit breaker, per agent run
    max_contain_per_hour: int = 10      # ... and across all runs in the gateway
    max_batch: int = 25                 # max items in any list argument of a containment/outbound tool
    max_proposals_per_run: int = 6      # stops a hijacked planner flooding the approval queue (reviewer fatigue)
    approval_ttl_seconds: int = 24 * 3600
    llm_max_calls_per_run: int = 8      # model calls are not tool calls; they get their own budgets
    llm_max_input_chars: int = 12_000   # far below the guard's text cap: a model never reads a megabyte
    llm_max_usd_per_run: float = 0.50
    llm_max_usd_per_hour: float = 5.00

    def __post_init__(self):
        self.protected_targets = {_norm(t) for t in self.protected_targets if str(t).strip()}
        self._rx = [re.compile(r"(?<![\w-])" + re.escape(p) + r"(?![\w-])") for p in self.protected_targets]

    def is_protected(self, value) -> bool:
        """True if a target string is, or names, a protected asset (case, spacing, FQDN, annotations)."""
        if not isinstance(value, str):
            return False
        v = _norm(value)
        return v in self.protected_targets or any(rx.search(v) for rx in self._rx)


class Approver:
    """Decides on actions that need a human. Returns 'approve', 'deny' or 'defer'."""

    def decide(self, request: dict) -> str:
        raise NotImplementedError


class ProposeOnly(Approver):
    """Default: record the action in the approval queue and wait for a human."""

    def decide(self, request: dict) -> str:
        return "defer"


class DenyAll(Approver):
    def decide(self, request: dict) -> str:
        return "deny"


class AutoApprove(Approver):
    """Lab and tests only. Protected targets and the circuit breaker still apply."""

    def decide(self, request: dict) -> str:
        return "approve"


class PromptApprover(Approver):
    def decide(self, request: dict) -> str:
        from .render import safe_text
        print(f"\nAPPROVAL NEEDED: {request['agent']} wants {request['tool']}({safe_text(request['args'])})")
        if request.get("tainted"):
            print(f"  WARNING: run is tainted by untrusted content: {request.get('taint_reasons')}")
        return "approve" if input("  approve? [y/N] ").strip().lower() == "y" else "deny"
