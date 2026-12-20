# BlueHarness Platform

A self-hosted blue-team platform where an LLM does the investigating (planning, choosing tools, following leads) and
deterministic code keeps it safe (a gateway that allows or refuses every tool call, human approval for anything that
changes a system, a tamper-evident audit log, spend limits).

**Status: just started.** Plan: [docs/PLAN.md](docs/PLAN.md). The earlier Python harness is kept unchanged on the branch
[`python-harness`](https://github.com/dilesh591/blueharness/tree/python-harness) (tag `python-harness-final`); it is the reference
implementation and test oracle for the safety rules.

Nothing here has run against a real model yet.
