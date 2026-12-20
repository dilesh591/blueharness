# [SUPERSEDED by PLATFORM_PLAN.md] AI-first investigator, first Python sketch

> The owner chose a Go + Next.js platform (see [PLATFORM_PLAN.md](PLATFORM_PLAN.md)). This Python sketch and the
> `blueharness/engine/` code are kept as an **experimental reference**: they compile and run, but are not tested, not wired
> into the CLI and not part of any release. The engine design (planner contract, evidence gate, case graphs) is the
> specification for the Go engine.


Decision from the owner: the model is the **core**, not an option. ARTEX (an LLM-driven pentesting platform) plans,
dispatches workers that run tools, writes what it finds into graphs, and ends a task only by proving the goal. This plan
does the same for blue-team work, and keeps what this project learned about running a model near attacker-controlled text.

What I know about ARTEX comes from its public pages as read by a helper agent, not from running it. Its stack is Go,
Next.js, PostgreSQL and Docker; ours stays standard-library Python so it can run anywhere, with Docker as the
recommended way to deploy it.

## Shape
```
 case (an alert, a report, a ticket)          model providers (Claude, OpenAI-compatible, Ollama..., with failover)
        |                                                  |
   +----v------------------ ENGINE -----------------------v----+
   | PLANNER (model): reads a structured case summary only,     |
   |   hypothesis + up to 4 tasks per round, from a closed set  |
   | WORKERS: run each task through the GATEWAY, read-only,     |
   |   arguments are gateway-issued handles, never raw text     |
   | READER (model): labels untrusted free text (fixed schema)  |
   | VERDICT GATE (code): the verdict is what the evidence      |
   |   proves; the model can raise, never lower or overclaim    |
   +----+-------------------------------------------------------+
        |  writes
   CASE STORE (SQLite): assets graph  |  investigation graph (tasks, observations, hypotheses)  |  findings with evidence ids
        |
   REPORT (every line cites an event/alert id)  +  containment PROPOSALS -> human approval -> audit log
```
Safety layer carried over unchanged: allowlists, handles with trust classes, scope gate, approval queue, hash-chained
audit, kill switch, budgets from the audit log, fuzzer, independent judges.

## What "AI core" means here, and what stays in code
| The model decides | Code decides |
|---|---|
| what to look at next (which host, user, related alerts) | what is allowed to run (gateway) |
| hypotheses and when it thinks it is done | what the evidence supports (verdict gate) |
| which leads are worth following within budget | what counts as a valid target (handles, trust classes) |
| the investigation narrative (labelled model-claimed) | containment: proposals only, human approves |

The deterministic playbooks are not deleted. They become (1) the baseline the verdict can never go below,
(2) the fallback when the model is unavailable, over budget, or invalid, and (3) the regression oracle for evaluation.

## Stages
| Stage | Contents | Needs a real model to prove |
|---|---|---|
| **0.7.0 (this release)** | case store, planner protocol, investigation engine, verdict gate, scripted planners, `investigate` command, Docker files | the "works with a real model" claim |
| 0.7.1 | worker concurrency, retest agent (re-run a finding's evidence: still present / fixed / cannot confirm), provider failover | no |
| 0.8 | read-only connectors (mail, then a SIEM, then cloud), egress allow-list proxy, tools run in disposable containers | the connectors need your systems |
| 0.9 | web console: cases, graphs, approvals, audit status, spend | no |
| 1.0 | live evaluation with a hosted model, sealed attacks, signed manifest; external review | yes (your API key) |

## Honest limits of this release
- Docker files are written but **untested**: Docker is not installed on the machine this was built on.
- There is still no real model behind any result: the planner is tested with scripted stand-ins.
- Workers run one after another; concurrency comes in 0.7.1.
- Data is simulated until the connectors in 0.8 exist.
