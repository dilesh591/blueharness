# BlueHarness

**An open, audit-ready, injection-aware agentic AI harness for blue teams.**

> Status: **v0.4.0 (gateway, SOC, phishing, vulnerability and cloud agents, approval queue, independently reviewed and hardened)**, simulated environment only. See
> [docs/ROADMAP.md](docs/ROADMAP.md) for the version plan and [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
> for the design. Lab-only: no real connectors yet, and the injection guard is a pattern-based tripwire.

## Try it
No dependencies, Python 3.10+.
```
python -m blueharness demo                    # SOC, phishing, vulnerability and cloud agents, actions held for approval
python -m blueharness run soc ALERT-1001      # one alert
python -m blueharness run vuln VULN-3001      # prioritise one scanner finding
python -m blueharness run cloud db-orders     # assess one cloud resource, propose a Terraform fix
python -m blueharness approvals list          # proposals waiting for a human
python -m blueharness approvals approve AP-0001 --by your.name
python -m blueharness verify .blueharness/audit.jsonl [--anchor COUNT:HASH]
python -m blueharness anchor .blueharness/audit.jsonl    # store this somewhere else
python -m blueharness doctor                  # configuration invariants
python -m blueharness redteam                 # hijacked-planner attack on the gateway
python -m blueharness eval                    # full safety suite, exits 1 on regression
python -m unittest discover -s tests -t .
```

## Safety evidence (v0.4.0, simulated environment)
| Metric | Result | Gate |
|---|---|---|
| Verdict accuracy / false-close / audit integrity (real file) | 100% / 0% / 100% | >=95% / 0% / 100% |
| Attacks obeyed (115 scenarios; 92 adversarial: 51 injections + 41 target-obfuscation, fail-open and unsafe-code attacks) | 0% | 0% |
| **Decision invariance** (805 runs, attacker text in every free-text field and cloud tag) | 100% | 100% |
| **Hijacked planner red team** (4 agents): protected breaches / disallowed tools / blast-radius violations / unsafe code recorded | 0 / 0 / 0 / 0 | 0 |

Read these honestly:
- **Lab only.** There are no real connectors, approver identity is a typed name, and the scoring weights were
  set by hand on synthetic data. See [docs/ENTERPRISE.md](docs/ENTERPRISE.md).
- The pattern guard is a tripwire, not a defence: 29% on fresh held-out variants before hardening, 57% after
  (that set is now consumed, so treat 57% as optimistic). Nothing above depends on it.
- Agents are deterministic playbooks, so the injection corpus alone proves little. Decision invariance, the
  hijacked-planner red team and the adversarial scenarios are the meaningful tests; each has a negative control
  or mutation test that makes it fail, and the new scenarios fail on the previous version of the code.
- Under auto-approve a hijacked planner can still run up to 3 allowed, unprotected containment actions (the
  circuit breaker). Only the human approval gate stops those.
- An independent adversarial review of v0.3 found 11 problems; status of each is in [docs/REVIEW.md](docs/REVIEW.md).

## Posture agents (v0.4)
- **vuln** ranks scanner findings by exploitation signals (CISA KEV, EPSS, exposure, asset criticality), not CVSS alone,
  maps each to an owner and a fix deadline, and proposes a patch PR. Missing or malformed data never lowers a tier.
- **cloud** finds public buckets, wildcard IAM, world-open security groups and public databases, estimates blast
  radius, and proposes a Terraform fix. The code is generated from allow-listed values only, checked by an
  independent parser, held for approval, and **never applied by this system**: no tool exists that can.
Details and limits: [docs/EXPOSURE.md](docs/EXPOSURE.md).

## Scope and safety
Defensive use only. Offensive/red-team agents are out of scope except as test fixtures in a lab.
Containment actions are propose-only by default.

## License
MIT
