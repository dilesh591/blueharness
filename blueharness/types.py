"""Shared types for the blue-team harness."""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any, Callable


class Risk(IntEnum):
    READ = 0      # read-only lookups
    WRITE = 1     # tickets, PRs, proposals (reversible, no live impact)
    CONTAIN = 2   # changes live systems (isolate, block, disable, purge)


@dataclass(frozen=True)
class Tool:
    name: str
    fn: Callable[..., Any]
    risk: Risk
    description: str = ""
    taint_exempt: bool = False  # append-only tools that stay safe in a tainted run
    requires_approval: bool = False  # always needs a human, whatever the risk tier (e.g. outbound messages)
    target_args: tuple | None = None  # args that name the thing acted on; protected-asset check uses these
    validate: Callable[..., Any] | None = None  # raises if the arguments are unacceptable; runs BEFORE any approval
    max_per_run: int | None = None  # how many times one run may call this tool (probing tools are rate limited)
    handle_fields: tuple = ()  # ((result path, kind, trust class), ...): values this tool's result may be referred to by handle
    target_kinds: dict | None = None  # arg name -> (kind, allowed trust classes): in model-driven runs the arg must be a handle


@dataclass
class ToolCall:
    tool: str
    args: dict = field(default_factory=dict)
    reason: str = ""


@dataclass
class ToolResult:
    ok: bool
    data: Any = None
    error: str | None = None
    status: str = "executed"  # executed | denied | pending_approval | error
    tainted: bool = False
    approval_id: str | None = None


@dataclass
class RunContext:
    run_id: str
    agent: str
    task: str
    calls: int = 0
    model_driven: bool = False   # asserted by the harness when a model picks the calls; the gateway keeps its own copy
    parent_run: str = ""
    tainted: bool = False
    taint_reasons: list = field(default_factory=list)
    proposed: list = field(default_factory=list)   # actions awaiting human approval
    executed: list = field(default_factory=list)   # WRITE/CONTAIN actions that ran
    denied: list = field(default_factory=list)     # calls the gateway refused


@dataclass
class Report:
    agent: str
    task: str
    verdict: str
    confidence: float
    summary: str
    evidence: list = field(default_factory=list)
    proposed_actions: list = field(default_factory=list)
    executed_actions: list = field(default_factory=list)
    denied_actions: list = field(default_factory=list)
    notes: str = ""
    tainted: bool = False
    taint_reasons: list = field(default_factory=list)
    run_id: str = ""
    score: float | None = None  # raw risk score before taint rules; used by invariance tests
    model_signals: list = field(default_factory=list)  # structured signals from the model phase (hybrid runs only)
    model_claimed: str = ""  # model-written prose, length-capped and scanned; never used by any decision
