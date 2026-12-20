# The platform: a self-hosted, LLM-driven blue-team system (plan)

**Decision (owner, after weighing Go against Python): Python backend, Next.js console, Docker for deployment.**
The earlier idea of a Go core was dropped: the tested Python harness is reused as the base instead of being rewritten, and
the investigation workload is dominated by model and network waits, so Go's speed advantage matters little here.

## Why this plan exists
The owner asked, from the start, for the blue-team counterpart of ARTEX: a self-hosted platform where the **LLM is the
engine**. Up to v0.6.1 this project was a safety harness with fixed playbooks and an optional model. That is now the
**foundation**: its gateway, audit log, approvals, budgets, scope gate, providers, fuzzer, judges and 358 scenarios are the
safety layer and the test suite. The product (an LLM that plans investigations on real data) is built on top.

What is known about ARTEX comes from its public pages as summarised by a helper agent (Go backend, Next.js UI, PostgreSQL,
Docker; a planner that dispatches workers; tools run in disposable containers behind an egress allow-list; an asset graph
plus an exploration graph; findings bound to captured evidence; a retest agent; multi-provider models with failover;
per-call approvals and audit logs). It was not run or reviewed in depth, and the two sites that describe it point at
different repositories, so check which is canonical before running anything from either.

## Product
You give it a **goal**; it plans, uses tools against your connected systems, records what it finds, and proves or fails to
prove the goal. Humans approve anything that changes a system.

| Module | What the model does | What the platform records |
|---|---|---|
| Investigate | takes an alert or case, plans reads across logs, identity, mail and cloud, follows leads | timeline, entity graph, ATT&CK-mapped findings with event ids |
| Hunt | takes a threat report, extracts indicators, hunts through telemetry, drafts and tests detection rules | hunt graph, tested rules, coverage |
| Cloud posture | reviews configuration, builds attack paths, proposes fixes as reviewable diffs | resource graph, findings, remediation proposals |
| Vulnerability | ranks findings by exploitation signals and exposure, groups fleet-wide, proposes patch plans | ranked queue, owners, SLAs |
| Phishing | investigates reported mail, scopes the campaign, proposes mailbox actions | campaign graph, affected users |
| **GRC** | maps findings and evidence to controls, keeps a risk register, checks policy against reality, drafts audit reports | control-to-evidence links, risk register, audit pack with every claim traced to a record |
| Retest | re-runs a finding's evidence after a fix | status: still reproducible / fixed / cannot confirm |

## Architecture
```
Next.js console  --->  Python API (panel)  --->  case store (SQLite now, Postgres later) + hash-chained audit log
                           |
                      ENGINE: planner loop + workers (threads)
                           |   every tool call goes through the GATEWAY (policy, handles, budgets, approvals, audit)
        +------------------+------------------+
   LLM providers     connectors (read-only)     tool sandbox
   Anthropic, OpenAI-  AWS first; then Elastic/  disposable containers, no default route,
   compatible, Ollama, Wazuh, Microsoft 365,     egress through an allow-list proxy, a separate
   with failover       Splunk                    runner holds the container socket
```
Docker compose ships: panel (API), runner, egress proxy, database (and worker images on demand). Dependencies: the harness
stays standard-library only; the platform may add a small number of pinned packages (database driver, ASGI server) inside the
container image, each reviewed before it is added.

## What already exists (from the harness) and what it becomes
| Existing | Role in the platform |
|---|---|
| gateway: allowlists, handles with trust classes, validators, budgets from the audit log, approvals, kill switch | **the enforcement point for every tool call, unchanged** |
| audit chain, approval queue, scope gate, fuzzer, independent judges | unchanged safety and test layer |
| providers (Claude, OpenAI-compatible incl. Ollama and Qwen), reader, data protection | model layer; failover added |
| deterministic agents (soc, ir, phishing, vuln, cloud, va, intel, detect) | the **baseline** the verdict never goes below, the fallback when the model fails, and the regression oracle |
| `engine/` (case store, planner contract, evidence gate, scripted planners) | **starting point of the engine**: experimental today, becomes tested and wired in P0 |

## Stages (each ends with tests that run on this machine and a pushed commit)
| Stage | Contents |
|---|---|
| P0 engine | take the experimental engine to a tested, wired `investigate` command: planner loop, case graphs, evidence gate, scripted-model tests, `case` commands |
| P1 concurrency and providers | parallel workers (threads, atomic task claiming), provider failover, spend and call budgets across a case |
| P2 first connector | **AWS, read-only** (CloudTrail, GuardDuty, Config, IAM) with stdlib SigV4 signing; tested against recorded fixtures and a local fake; real use needs a read-only role you create |
| P3 API and console | Python API; Next.js console: cases, graphs, evidence, approvals, spend, audit status |
| P4 modules | Investigate and Cloud posture first, then Hunt, Vulnerability, Phishing, Retest |
| P5 GRC | control mapping (ISO 27001, SOC 2, NIST CSF), evidence collector, risk register, policy-vs-reality, audit report |
| P6 isolation | tool sandbox, egress proxy, per-task networks, compose hardening, authenticated approvers (`identity.py` draft) and signing (`signing.py` draft) |
| P7 evaluation | live runs against a hosted model with a sealed attack set and a signed manifest |
| Later | more connectors (Elastic, Wazuh, Microsoft 365, Splunk), scheduled retests, multi-user roles |

## Constraints and honest limits
- **Scale.** ARTEX has thousands of commits and a team. This is a long, staged build; P0 to P3 is a thin but working slice,
  not feature parity.
- **Docker is not installed on the build machine**, so container files are written untested until Docker is available.
- **No real model has run against any of this.** Tests use scripted stand-ins until you run a live evaluation with your own
  key. A laptop that cannot run local models means a hosted model for real use.
- **Real connectors need your access.** The AWS connector is verified against fixtures here; using it on real data needs a
  read-only role you create and a decision about what it may read.
- **Safety claims stay narrow.** With a model planning, the claim is "a misled model still cannot do anything the gateway
  forbids", plus measured bounds, not "text cannot steer it".
- **Go** was installed on this machine for the abandoned Go plan; it is unused and can be removed.
