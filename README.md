# BlueHarness

**An open, audit-ready, injection-aware agentic AI harness for blue teams.**

> Status: **v0.2 (Skeleton + Tier-1 SOC agent)**, simulated environment only. See
> [docs/ROADMAP.md](docs/ROADMAP.md) for the version plan and [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
> for the design. Not production-ready: no real connectors yet, and the injection guard is pattern-based.

## Try it
No dependencies, Python 3.10+.
```
python -m blueharness demo                  # four SOC scenarios, containment held for approval
python -m blueharness run soc ALERT-1001    # one alert
python -m blueharness verify .blueharness/audit.jsonl   # check the audit hash chain
python -m unittest discover -s tests -t .   # run the tests
```
The demo shows: a true positive (contain proposed, nothing executed), a false positive (closed),
an injected alert on a protected domain controller (containment denied, escalated), and an injected
low-risk alert that would have been auto-closed (escalated instead).

## Why
AI SOC agents are arriving fast, but common gaps remain:

| Gap in current tools | BlueHarness answer |
|---|---|
| Prompt injection via logs, emails and alerts | Taint tracking: injected content disables auto-close and gates write actions |
| Approval gates that slow response or become rubber stamps | Autonomy ladder and evidence-first approvals |
| Autonomous actions that fail audits | Hash-chained audit log with replay |
| No link to governance | GRC layer: control mapping and evidence collection |
| Guardrails blind to business context | Protected-asset list (e.g. domain controllers can never be contained) |
| Vendor-reported accuracy only | Built-in eval suite with injection scenarios, run in CI |
| Lock-in and per-investigation pricing | Model-agnostic, self-hostable, MCP connectors |

## Core idea
The agents are replaceable. The **gateway** is the product. Every tool call, from any agent or model,
passes through one policy layer: least privilege, risk tiers (READ / WRITE / CONTAIN), protected assets,
human approval, injection scanning, taint tracking and a tamper-evident audit log.

## Agents (planned)
SOC tier-1 triage, phishing response, vulnerability triage, cloud misconfiguration, incident-response
timeline copilot, threat-intel to detection rules, plus an MCP/tool security scanner and a GRC layer.

## Scope and safety
Defensive use only. Offensive/red-team agents are out of scope except as test fixtures in a lab.
Containment actions are propose-only by default.

## License
MIT
