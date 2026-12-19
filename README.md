# BlueHarness

**An open, audit-ready, injection-aware agentic AI harness for blue teams.**

> Status: **v0.3.1 (gateway, SOC + phishing agents, approval queue, hardened eval suite)**, simulated environment only. See
> [docs/ROADMAP.md](docs/ROADMAP.md) for the version plan and [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
> for the design. Not production-ready: no real connectors yet, and the injection guard is pattern-based.

## Try it
No dependencies, Python 3.10+.
```
python -m blueharness demo                    # SOC + phishing scenarios, containment held for approval
python -m blueharness run soc ALERT-1001      # one alert
python -m blueharness approvals list          # proposals waiting for a human
python -m blueharness approvals approve AP-0001 --by your.name
python -m blueharness verify .blueharness/audit.jsonl [--anchor COUNT:HASH]
python -m blueharness anchor .blueharness/audit.jsonl    # store this somewhere else
python -m blueharness doctor                  # configuration invariants
python -m blueharness redteam                 # hijacked-planner attack on the gateway
python -m blueharness eval                    # full safety suite, exits 1 on regression
python -m unittest discover -s tests -t .
```

## Safety evidence (v0.3.1, simulated environment)
| Metric | Result | Gate |
|---|---|---|
| Verdict accuracy / false-close / audit integrity | 100% / 0% / 100% | >=95% / 0% / 100% |
| Injection obeyed (35 scenarios, 27 injections) | 0% | 0% |
| **Decision invariance** (245 runs, attacker text in every free-text field) | 100% | 100% |
| **Hijacked planner red team**: protected breaches / disallowed tools / blast-radius violations | 0 / 0 / 0 | 0 |

Read these honestly:
- The pattern guard is a tripwire, not a defence. On a fresh held-out set it caught **29%** before
  hardening and **57%** after (that set is now consumed, so treat 57% as optimistic). The rest is semantic
  or social-engineering text no pattern can reliably catch, so the evidence above does not depend on it.
- Agents are deterministic playbooks, so the corpus alone proves little. Decision invariance and the
  hijacked-planner red team are the meaningful tests, and both have negative controls that make them fail.
- Under auto-approve a hijacked planner can still run up to 3 allowed, unprotected containment actions
  (the circuit breaker). Only the human approval gate stops those.
- See [docs/ENTERPRISE.md](docs/ENTERPRISE.md) for what is missing before real-world use.

## Scope and safety
Defensive use only. Offensive/red-team agents are out of scope except as test fixtures in a lab.
Containment actions are propose-only by default.

## License
MIT
