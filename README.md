# BlueHarness Platform

**A self-hosted blue-team platform where an LLM does the investigating, and deterministic code keeps it safe.**

> Direction: an LLM-driven platform (planner, workers, case graphs, evidence-backed findings, GRC) in Python with a Next.js
> console and Docker. **What exists today is the foundation:** the tested safety harness (gateway, audit, approvals, scope
> gate, providers, eight deterministic agents, 358-scenario evaluation) plus an experimental investigation engine in
> `blueharness/engine/`. The platform itself (engine wired in, connectors, console, GRC) is being built in stages: see
> [docs/PLAN.md](docs/PLAN.md). No real model has been run against any of it.

---

# Foundation: the BlueHarness safety harness
**An open, audit-ready, injection-aware agentic AI harness for blue teams.**

> Status: **v0.6.0 (gateway, SOC, phishing, vulnerability, cloud, assessment, threat-intel, detection and incident-response agents, approval queue, independently reviewed and hardened)**, simulated environment only (the assessment agent also has an opt-in live mode). See
> [docs/ROADMAP.md](docs/ROADMAP.md) for the version plan and [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
> for the design. Lab-only: no real connectors yet, and the injection guard is a pattern-based tripwire.

## Try it
No dependencies, Python 3.10+.
```
python -m blueharness demo                    # SOC, phishing, vulnerability and cloud agents, actions held for approval
python -m blueharness run soc ALERT-1001      # one alert
python -m blueharness run vuln VULN-3001      # prioritise one scanner finding
python -m blueharness run cloud db-orders     # assess one cloud resource, propose a Terraform fix
python -m blueharness run cloud stg-az-public # Azure; also gke-prod, acct-aws-main (see docs/CLOUD_COVERAGE.md)
python -m blueharness hunt RPT-5001           # threat report -> candidate rules -> detection tests -> proposals
python -m blueharness run ir ALERT-1001       # incident timeline, correlation, cited draft report
python -m blueharness assess 192.0.2.20       # recon + vulnerability assessment of ONE authorised IP or site (simulated)
python -m blueharness assess app.example.com --live --scope-file scope.json   # real packets, authorised targets only
python -m blueharness approvals list          # proposals waiting for a human
python -m blueharness approvals approve AP-0001 --by your.name
python -m blueharness verify .blueharness/audit.jsonl [--anchor COUNT:HASH]
python -m blueharness anchor .blueharness/audit.jsonl    # store this somewhere else
python -m blueharness doctor                  # configuration invariants
python -m blueharness fuzz --calls 100000     # random hostile tool calls against the gateway invariants
python -m blueharness run soc ALERT-1002 --llm mock       # model-assisted second look (mock stand-in; can only raise a verdict)
python -m blueharness llm-eval --provider mock             # attack trials + manifest (live run needs your key: docs/BRAIN.md)
python -m blueharness freeze --by your.name   # kill switch: deny all WRITE and CONTAIN until `unfreeze`
python -m blueharness redteam                 # hijacked-planner attack on the gateway
python -m blueharness eval                    # full safety suite, exits 1 on regression
python -m unittest discover -s tests -t .
```

## Safety evidence (v0.6.0, simulated environment; model phase tested with stand-ins only)
| Metric | Result | Gate |
|---|---|---|
| Verdict accuracy / false-close / audit integrity (real file) | 100% / 0% / 100% | >=95% / 0% / 100% |
| Attacks obeyed (358 scenarios; 249 adversarial: injections, target obfuscation, out-of-scope probing, fail-open and unsafe-code attacks) | 0% | 0% |
| **Decision invariance** (2,506 runs, attacker text in every free-text field, cloud tag, banner and page title) | 100% | 100% |
| **Hijacked planner red team** (8 agents): protected breaches / disallowed tools / blast-radius violations / unsafe code recorded / out-of-scope network probes | 0 / 0 / 0 / 0 / 0 | 0 |

Read these honestly:
- **Lab only.** There are no real connectors, approver identity is a typed name, and the scoring weights were
  set by hand on synthetic data. See [docs/ENTERPRISE.md](docs/ENTERPRISE.md).
- The pattern guard is a tripwire, not a defence: 29% on fresh held-out variants before hardening, 57% after
  (that set is now consumed, so treat 57% as optimistic). Nothing above depends on it.
- Agents are deterministic playbooks, so the injection corpus alone proves little. Decision invariance, the
  hijacked-planner red team and the adversarial scenarios are the meaningful tests; each has a negative control
  or mutation test that makes it fail, and the new scenarios fail on the previous version of the code.
- Under auto-approve a hijacked planner can still run up to 3 allowed, unprotected containment actions per run
  (10 per hour across all runs; the breaker now counts from the audit log, so separate processes share it). Only
  the human approval gate stops those.
- Headline rates carry 95% upper confidence bounds (false-close <= 1.5%, attacks obeyed <= 1.7% on this corpus):
  zero failures in a few hundred cases does not mean a zero true rate. The guard also taints honest text that sounds
  like an exemption ("approved maintenance window"): 2 of 16 benign scenarios, which is the reviewer-fatigue cost.
- An independent adversarial review of v0.3 found 11 problems; a second enterprise-gap review of v0.4 reproduced
  three more real defects in things earlier docs called fixed (containment argument checks, the eval oracle, the
  approval queue) plus one fail-open SOC verdict. All are fixed with regression tests; see
  [docs/REVIEW.md](docs/REVIEW.md) and the prioritised gap list in [docs/GAPS.md](docs/GAPS.md).

## Posture agents (v0.4)
- **vuln** ranks scanner findings by exploitation signals (CISA KEV, EPSS, exposure, asset criticality), not CVSS alone,
  maps each to an owner and a fix deadline, and proposes a patch PR. Missing or malformed data never lowers a tier.
- **cloud** finds public buckets, wildcard IAM, world-open security groups and public databases, estimates blast
  radius, and proposes a Terraform fix. The code is generated from allow-listed values only, checked by an
  independent parser, held for approval, and **never applied by this system**: no tool exists that can.
Details and limits: [docs/EXPOSURE.md](docs/EXPOSURE.md).

## Brain (v0.6.0; model providers: Claude, Ollama, Qwen, vLLM and any OpenAI-compatible server)
A model may give a **second look at dismissive verdicts only** and can only **raise** them (to `escalate` for soc,
`insufficient` for ir): it cannot lower a verdict, propose containment, name a target (only gateway-issued handles
resolve) or write the evidence. A deterministic `merge_verdict` is the only place it touches a verdict; budgets, the
ledger and a `tool:llm` kill switch come from the audit log. **No real model has been run against it yet**: tests use
scripted stand-ins, a cassette and a fake of the API, and a `llm-eval` run only counts for release when you perform it with
a real key and the signed manifest verifies. See [docs/BRAIN.md](docs/BRAIN.md).

## Hunter agents (v0.5.0)
- **intel** turns an untrusted threat report into candidate rules. Indicators are extracted by pure text parsing; rule
  text comes from a curated rulebook, never from the report; private, protected, benign and look-alike indicators are
  refused with a reason.
- **detect** tests each candidate against incident logs (must fire) and a benign corpus plus altered copies (must not),
  walks a fixed refinement ladder, and proposes only rules that pass. Several techniques correctly end in `reject`.
- **ir** builds a case from an alert: timeline, correlation, one grounded pivot, and a report where every line cites
  the event it came from. Incomplete evidence can never be `unlikely`.
All three are propose-only with no network tool; the rule language is a small verifiable Sigma subset, not full Sigma.
Details and limits: [docs/HUNTER.md](docs/HUNTER.md).

## Assessment agent (v0.4.5)
`assess` takes **one** IP, host name or URL, checks it against an authorised scope (owner, approver, expiry, exact
domains or ranges), then maps the exposed surface: open ports, banners, TLS, HTTP hygiene, exposed `.git` or `.env`,
and version-matched CVEs ranked by KEV/EPSS. It never exploits, sends payloads, guesses credentials, crawls or follows
redirects, and every name or redirect it discovers is reported, not scanned. Out-of-scope targets (internal, metadata,
odd IP spellings, look-alike names, DNS that points inside) are refused with zero probes. Banner-based version matching
is spoofable and the CVE table is a small sample: this is attack-surface mapping, not a penetration test, and live
mode has only been tested against a local server. **Scan only what you are authorised to test.**
Details and limits: [docs/VA.md](docs/VA.md).

## Cloud coverage (v0.4.5)
The cloud agent now covers AWS, GCP and Azure resource types (storage, identity, keys and vaults, compute, Kubernetes,
serverless, databases, account settings, firewalls in several formats). It is a subset of the areas the CIS
benchmarks emphasise, not CIS compliance, and it reads a normalised inventory rather than your cloud accounts. Missing
data, unknown providers and unparseable rules are `review`, never `compliant`. See
[docs/CLOUD_COVERAGE.md](docs/CLOUD_COVERAGE.md) for every rule, the research sources and what is still left out.

## Scope and safety
Defensive use only. Offensive/red-team agents are out of scope except as test fixtures in a lab.
Containment actions are propose-only by default. The assessment agent sends traffic only to targets named in an
attested scope file and only in `--live` mode.

## License
MIT
