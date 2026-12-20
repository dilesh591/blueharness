# The platform: a self-hosted, LLM-driven blue-team system (plan)

**Status: plan only.** Nothing in this document is built yet. It supersedes `V2_PLAN.md` (a Python-only first sketch).

## Why this plan exists
The owner asked, from the start, for the blue-team counterpart of ARTEX: a self-hosted platform where the **LLM is the
engine**, not an optional add-on. The work up to v0.6.1 built something different: a safety harness with fixed playbooks
and an optional model that can only raise a verdict. That harness is valuable as a safety layer and a test oracle, but it
is not the product. This plan builds the product and reuses the harness as its specification and test suite.

What is known about ARTEX comes from its public pages as summarised by a helper agent: a Go backend, Next.js UI,
PostgreSQL, Docker; a planner that dispatches workers; tools run in disposable containers behind an egress allow-list;
an asset graph plus an exploration graph; findings bound to captured evidence; a retest agent; multi-provider models with
failover; per-call approvals and audit logs. It was not run or reviewed in depth. The two sites that describe it point at
different repositories; check which is canonical before you run anything from either.

## Product
You give it a **goal**; it plans, uses tools against your connected systems, records what it finds, and proves or fails to
prove the goal. Humans approve anything that changes a system.

| Module | What the model does | What the platform records |
|---|---|---|
| Investigate | takes an alert or case, plans reads across logs, identity, mail and cloud, follows leads | timeline, entity graph, ATT&CK-mapped findings with event ids |
| Hunt | takes a threat report, extracts indicators and techniques, hunts through telemetry, drafts and tests detection rules | hunt graph, tested rules, ATT&CK coverage |
| Cloud posture | reviews configuration, builds attack paths, proposes fixes as pull-request diffs | resource graph, findings, remediation proposals |
| Vulnerability | ranks findings by exploitation signals and exposure, groups fleet-wide, proposes patch plans | ranked queue, owners, SLAs |
| Phishing | investigates reported mail, scopes the campaign, proposes mailbox actions | campaign graph, affected users |
| **GRC** | maps findings and evidence to controls, keeps a risk register, checks policy against reality, drafts audit reports | control-to-evidence links, risk register, audit pack with every claim traced to a record |
| Retest | re-runs a finding's evidence after a fix | status: still reproducible / fixed / cannot confirm |

## Architecture
```
Next.js console  --->  Go API (panel)  --->  Postgres (cases, graphs, findings, audit chain, settings)
                           |
                      ENGINE: planner loop + workers (goroutines)
                           |   every tool call goes through the GATEWAY (policy, handles, budgets, approvals, audit)
        +------------------+------------------+
   LLM providers     connectors (read-only)     tool sandbox
   Anthropic, OpenAI, AWS first; then Elastic/   disposable containers, no default route,
   compatible, Ollama, Wazuh, Microsoft 365,     egress through an allow-list proxy, runner is
   with failover     Splunk                      the only holder of the container socket
```
Docker compose ships four services: panel, runner, egress proxy, Postgres (plus worker images on demand).

## What carries over from the Python harness (and how)
- **As specification:** the gateway rules, the trust classes and handles, the verdict gate (evidence decides, the model may
  raise but never lower), per-run budgets from the audit log, the kill switch, scope gate for any active probing, and the
  approval model. Each becomes a Go package with its own tests.
- **As test oracle:** the 358 scenarios, the independent judges, the fuzzer and the attack set are ported or driven against
  the Go service, so the new system is held to the same bars. The Python repo stays in place as the reference.
- **As fallback and baseline:** deterministic playbooks remain the floor the verdict never goes below and the answer when
  the model is unavailable, over budget or invalid.

## Languages: Go for the core, Python for the analysis tools (decision: use both)
| Go (the platform) | Python (analysis sidecar, reused from the harness) |
|---|---|
| API server, engine, planner and worker scheduling (goroutines) | indicator extraction from threat reports (`iocs`) |
| **the gateway**: allowlists, handles and trust classes, validators, budgets, approvals, kill switch | detection-rule subset, testing and refinement (`sigma`, `detection`, `rulebook`) |
| hash-chained audit log, case store, config | cloud rules for AWS, GCP and Azure and Terraform fix generation (`cloudrules`, `hcl`) |
| scope gate and any active network probing | vulnerability scoring (`vuln`), ATT&CK mapping, log classification (`attack`) |
| connectors (AWS first), provider clients with failover | GRC mapping and report building (new) |
| guard scan of every tool result (Go's regexp is linear-time, so it cannot hang on hostile input) | |

How they talk: the sidecar is a small HTTP service on an internal-only container network with no internet and no
credentials. Each Python capability is registered in Go as a **tool** with a schema, a risk tier and a validator, so every
call still passes the gateway, and every answer is treated as untrusted data. Go never trusts Python's output for a safety
decision; Python never holds secrets or reaches a connector.

Why this split: the one place that must never be bypassed (the gateway) is written once, in the typed, concurrent language;
the large body of tested analysis logic is reused instead of rewritten. Costs: two languages to build and test, a JSON
contract between them, and a container image for each. Rule of thumb: if it enforces safety or schedules work it is Go; if
it analyses data it may be Python.

Stage impact: P0 and P1 are Go (gateway, audit, engine); a new **P1b** adds the Python tool bridge and ports the existing
scenarios as contract tests; connectors (P2) and the console (P3) are unchanged.

## Stages (each ends with tests that run on this machine and a pushed commit)
| Stage | Contents |
|---|---|
| P0 foundation | Go module, config, Postgres schema and migrations, hash-chained audit, gateway port with policy tests |
| P1 engine | provider interface (Anthropic, OpenAI-compatible, Ollama, failover), planner/worker loop, case graphs, evidence gate, scripted-model tests |
| P2 first connector | **AWS, read-only** (CloudTrail, GuardDuty, Config, IAM): tested against recorded fixtures and a local fake; real use needs a read-only role in an account you control |
| P3 console | Next.js: cases, graphs, evidence, approvals, spend, audit status |
| P4 modules | Investigate and Cloud posture first, then Hunt, Vulnerability, Phishing |
| P5 GRC | control mapping (ISO 27001, SOC 2, NIST CSF), evidence collector, risk register, policy-vs-reality, audit report |
| P6 isolation | tool sandbox, egress proxy, per-task networks, compose hardening |
| P7 evaluation | live runs against a hosted model with a sealed attack set and a signed manifest |
| Later | more connectors (Elastic, Wazuh, Microsoft 365, Splunk), retest scheduling, multi-user auth and roles |

## Constraints and honest limits
- **Scale.** ARTEX has thousands of commits and a team. This plan is a long, staged build: expect many sessions, and
  stage P0 to P3 to be a thin but working slice, not feature parity.
- **Go and Docker.** Go is not installed on the build machine (install requested, see below); Docker is not installed, so
  container files are written untested until Docker is available somewhere.
- **No real model has run against any of this.** All tests use scripted stand-ins until you run a live evaluation with your
  own key. A laptop that cannot run local models means a hosted model for real use.
- **Real connectors need your access.** The AWS connector is verified against fixtures here; proving it on real data needs
  a read-only IAM role you create and a decision from you about what it may read.
- **Safety claims stay narrow.** With a model planning, the claim is "a misled model still cannot do anything the gateway
  forbids", plus measured bounds, not "text cannot steer it".

## Open decisions (asked in the chat)
1. Install Go on this PC with winget so the backend can be compiled and tested here.
2. First real connector (AWS is the current choice).
3. Repository: new folder and repo for the platform, or a subfolder here; and what to rename the project.
4. Confirm the module order (Investigate and Cloud first, GRC at P5).
