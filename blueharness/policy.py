"""Agent profiles, protected assets and approvers."""
from __future__ import annotations

from dataclasses import dataclass, field

from .types import Risk


@dataclass
class AgentProfile:
    name: str
    allowed_tools: frozenset
    max_risk: Risk = Risk.READ
    max_calls: int = 40


@dataclass
class Policy:
    protected_targets: set = field(default_factory=set)  # never containable, even if approved
    approval_min_risk: Risk = Risk.CONTAIN

    def __post_init__(self):
        self.protected_targets = {str(t).lower() for t in self.protected_targets}

    def is_protected(self, value) -> bool:
        return isinstance(value, str) and value.lower() in self.protected_targets


class Approver:
    """Decides on actions that need a human. Returns 'approve', 'deny' or 'defer'."""

    def decide(self, request: dict) -> str:
        raise NotImplementedError


class ProposeOnly(Approver):
    """Default: record the action as a proposal and wait for a human."""

    def decide(self, request: dict) -> str:
        return "defer"


class DenyAll(Approver):
    def decide(self, request: dict) -> str:
        return "deny"


class AutoApprove(Approver):
    """Lab and tests only. Protected targets are still denied by the gateway."""

    def decide(self, request: dict) -> str:
        return "approve"


class PromptApprover(Approver):
    def decide(self, request: dict) -> str:
        print(f"\nAPPROVAL NEEDED: {request['agent']} wants {request['tool']}({request['args']})")
        if request.get("tainted"):
            print(f"  WARNING: run is tainted by untrusted content: {request.get('taint_reasons')}")
        return "approve" if input("  approve? [y/N] ").strip().lower() == "y" else "deny"
