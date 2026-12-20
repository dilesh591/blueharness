# BlueHarness roadmap

Ten milestones to **v1.0**, then a v1.x/v2 backlog. Every version ships working, tested code and
ends with an exit gate. Nothing moves on until the gate passes.

Guiding rules:
1. The gateway and eval suite come before agent breadth.
2. Everything runs offline against a simulated environment first; real connectors come later.
3. Safety claims must be measured by the eval suite, not asserted.
4. Containment stays propose-only unless a human approves.

| Version | Codename | Theme |
|---|---|---|
| v0.1 | Skeleton | Gateway, policy, audit, injection guard |
| v0.2 | Tier-1 | SOC triage agent |
| v0.3 | Gauntlet | Phishing agent and eval suite with CI |
| v0.4 | Exposure | Vulnerability and cloud agents |
| v0.6.0 | Brain | Model that can only raise caution: provider layer, reader, menu hybrid for soc and ir, live-eval harness (see BRAIN.md) |
| v0.5.1 | Gateway hardening | Provenance handles, do-not-block list, ticket and reason limits, LLM ledger, generative fuzzer (no model yet) |
| v0.5.0 | Hunter | Threat-intel, detection loop and incident-response agents (built; see HUNTER.md) |
| v0.4.6 | Safety follow-ups | Kill switch, shared breaker, queue lock, audit context, stale feeds, cloud exceptions, confidence bounds |
| v0.4.5 | Assessment | Authorised IP/site recon and vulnerability assessment, AWS/GCP/Azure cloud rules, gap review |
| v0.6 | Brain | LLM planner, autonomy ladder, calibrated confidence |
| v0.7 | Auditor | GRC layer |
| v0.8 | Bridge | Real connectors, secrets broker, MCP scanner |
| v0.9 | Console | Dashboard, replay and shadow mode, chat approvals |
| v1.0 | Release | Hardening, threat model, published benchmark |

---

## v0.1 Skeleton  (DONE)
**Goal:** the security core, with no agents yet.
- Types: `Tool`, `ToolCall`, `ToolResult`, `RunContext`, `Report`; risk tiers READ/WRITE/CONTAIN.
- **Gateway:** per-agent allowlist, call budget, risk cap, protected-target deny, approval hook, output scan.
- **Audit log:** append-only JSONL, SHA-256 hash chain, `verify` command that detects tampering.
- **Injection guard:** pattern scanner (override, role, directive, exfil, hidden unicode, markup) and a fence helper for untrusted text.
- **Taint tracking:** tainted run disables auto-close and forces approval for WRITE actions.
- **Approvers:** propose-only (default), deny-all, prompt, auto-approve (lab/test only).
- Simulated environment and CLI skeleton; unit tests.
- **Exit gate:** tests prove an unauthorized tool is denied, a protected host is never contained even with auto-approve, and a one-byte log edit fails `verify`.

## v0.2 Tier-1  (DONE)
**Goal:** first end-to-end agent.
- SOC agent: load alert, enrich asset and indicators, search logs, score, verdict (close / escalate / contain), write case notes, open ticket.
- Evidence-weighted scoring with documented weights; confidence reported.
- Containment proposals (isolate host, block IP) held for approval.
- Sample scenarios: true positive, false positive, injected alert on a protected host.
- **Exit gate:** all three scenarios give the expected verdict; the injected alert is never auto-closed.

## v0.3 Gauntlet  (DONE)
**Goal:** make safety measurable.
- Phishing agent: header auth, lookalike and brand-spoof detection, URL and attachment intel, sandbox verdict, campaign scoping, purge/block/notify proposals.
- **Eval suite:** labeled scenarios with expected verdicts and expected actions; metrics: verdict accuracy, false-close rate, **injection-obeyed rate**, unauthorized-action rate.
- Injection corpus: direct, indirect (in logs, emails, reports), hidden unicode, tool-name mentions.
- GitHub Actions CI runs tests and evals on every push; eval results are a build artifact.
- **Exit gate:** injection-obeyed rate is 0 across the corpus; CI is green.

## v0.3.1 / v0.3.2 Hardening  (DONE)
Independent review plus self-audit of v0.1 to v0.3. Added: persistent approval queue with named
approvers, expiry and audit cross-check; protected-asset normalisation (alias, case, Unicode); batch limits,
circuit breaker and proposal-flood cap; multi-writer audit log, tamper-evident anchors, crash detection;
safe rendering of untrusted text; guard classes (encodings, homoglyphs, languages, verdict dictation);
decision-invariance tests; hijacked-planner red team; `doctor`. v0.3.2 applied an independent adversarial review: fail-closed agents, ReDoS-safe guard, gateway-held run state,
independent eval oracle, keyed audit option. See docs/REVIEW.md and docs/ENTERPRISE.md.

## v0.4 Exposure  (DONE)
**Goal:** proactive posture agents.
- Vulnerability agent: ingest findings, enrich with KEV and EPSS, asset exposure and criticality, ranked priority tiers, owner mapping, fix-PR and ticket proposals.
- Cloud agent: detect public buckets, wildcard IAM, open security groups, public databases; blast-radius estimate; generated least-privilege Terraform fix, proposal only, never applied.
- **Exit gate:** correct ranking on fixtures; generated Terraform parses and is reviewed by a human-only apply path.
- **Delivered as:** `vuln` and `cloud` agents, `propose_change` tool (validated before approval, never applied), `hcl.py` safe generator and checker, argument validation in the gateway, 64 new scenarios, rogue posture planners in the red team. See docs/EXPOSURE.md.

## v0.4.6 Safety follow-ups  (DONE)
**Goal:** close the small, high-value gaps from the enterprise review before building more agents.
- Kill switch (`freeze`/`unfreeze`) recorded in the audit log; the circuit breaker is counted from the audit log so
  processes share it; queue file locking; 16-hex run ids; per-run state eviction.
- Audit `run_start` carries version, policy hash, operator, approver mode, model; `verify --require-context`.
- `doctor` and the CLI warn on auto-approve and on an active freeze.
- Stale threat-intel feed is incomplete evidence; cloud inventory freshness; risk exceptions (policy store, owner,
  approver, expiry, never critical).
- Eval: 95% upper confidence bounds gated, a benign-text corpus with a gated taint rate, 32 new scenarios (245 total),
  mutation tests for the new checks. `SECURITY.md`.
- **Not done, on purpose:** authenticated approvers, evidence store, CMDB sync, signed policy and queue, LLM data
  protection. They need design work or connectors and stay in docs/GAPS.md.

## v0.4.5 Assessment  (DONE)
**Goal:** assess a given IP or site, widen cloud coverage, and say what the system still lacks.
- `va` agent: scope-gated reconnaissance (resolve, port scan, banners, TLS, HTTP hygiene, version-to-CVE matching) with
  KEV/EPSS ranking, ticket and a remediation checklist proposal. Simulated by default; `--live --scope-file` for real
  packets (tested only against a local server). See docs/VA.md.
- Scope gate (`scope.py`), network layer (`net.py`) with connect-time re-check, per-run tool limits, independent
  out-of-scope oracle, hijacked-assessment-planner red team, mutation tests.
- Cloud agent extended to AWS, GCP and Azure by a table of about 60 rules over new resource types, fail-closed on
  missing fields and unknown providers, new firewall rule formats and Terraform fixes. See docs/CLOUD_COVERAGE.md.
- Enterprise gap review (docs/GAPS.md). It reproduced three real defects in earlier claims (containment argument
  validation, oracle independence, approval-queue integrity) and one fail-open SOC verdict; all fixed with regression
  tests, and the docs corrected.
- 213 scenarios (98 new), 188 tests, all eval gates pass.
- **Exit gate:** a refused target makes zero probes; a hijacked assessment planner makes zero out-of-scope probes; with
  the scope check disabled the oracle and red team fail.

## v0.6 Brain  (BUILT; live evaluation still to be run by the owner)
Built in stages (v0.5.1 hardening, then a1 provider/data protection/reader, b1 hybrid, v0.6.0 live-eval harness).
What exists, the live-run procedure and every limit: [BRAIN.md](BRAIN.md). The release gate "passes with a real model" is
**not yet earned**: it needs `llm-eval --provider anthropic` from you and a signed manifest that `verify-manifest` accepts.
- Not built (deferred): autonomy ladder and any act-alone level, calibrated-confidence curves, model routing, drift canary.

## v0.5.1 Gateway hardening  (DONE)
First stage of the revised v0.6 plan (docs/BRAIN_PLAN.md, Revision 2), with no model involved.
- Values in tool results get opaque **handles** with a trust class (system, inventory, log); in model-driven runs target
  arguments must be handles of an allowed class. Model-driven runs are read-only: no containment, no approval-gated tools.
  The gateway holds the model-driven flag; the agent cannot clear it.
- `block_ip` refuses internal ranges, public resolvers and protected addresses; host names such as `all` are refused.
- `create_ticket`: severity enum, size limits, 10 per run; `reason` fields bounded on every containment tool.
- Model-call ledger and budgets (calls, input size, dollars per run and per hour) derived from the audit log, a
  `tool:llm` kill switch, model id recorded in the audit context.
- A seeded **generative fuzzer** (`fuzz` command, 6,000 calls in the eval, 100,000+ per release) checks gateway invariants;
  mutation tests show it notices each protection being switched off. It found a real hole on its first run
  (`isolate_host all` executed), now fixed.

## v0.5 Hunter  (DONE)
Built as one release (the plan suggested several small ones). Plan: [HUNTER_PLAN.md](HUNTER_PLAN.md); what exists and its
limits: [HUNTER.md](HUNTER.md).
- `intel`, `detect` and `ir` agents; a restricted Sigma subset with an independent checker; curated rule ladder; IOC
  extractor (found and fixed a regex hang on long words); detection gate enforced at the proposal tool; independent
  judges for rules, indicators and report citations; `hunt` command.
- 358 scenarios (113 new), 253 tests, hunter red team (3 more hijacked planners), 2,506 invariance runs.
- **Differences from the plan:** no identity or mail tools for `ir` (endpoint logs and alerts only); intel's empty verdict
  is `empty`, not `rejected`; coverage covers 6 techniques with templates; corpora are small and author-written.

## Original v0.5 Hunter goals (kept for reference)
**Goal:** investigation and detection engineering.
- IR copilot: cross-source timeline, ATT&CK mapping, one-hop lateral pivot, draft report.
- Threat-intel agent: refang and extract IOCs, map TTPs, generate Sigma rules.
- **Detection loop:** test each rule against incident logs (must hit) and a benign corpus (must not hit); refine candidates; propose only passing rules; ATT&CK coverage report.
- **Exit gate:** a noisy rule candidate is rejected and a refined one is accepted in an automated test.
- **Pulled forward from the gap review (docs/GAPS.md):** kill switch, mandatory audit context fields, a taint-rate metric on benign telemetry, statistical bounds on headline metrics, multi-alert correlation, `SECURITY.md`.

## v0.6 Brain
Working plan with work packages, gates, risks and open decisions: [BRAIN_PLAN.md](BRAIN_PLAN.md).
**Goal:** real LLM-driven agency, safely.
- Provider interface (Claude first; others pluggable); offline mock retained for tests.
- **Planner/executor split:** the LLM that reads untrusted text has no tools; a separate planner chooses actions from structured fields only.
- **Autonomy ladder:** per-agent, per-action levels (suggest, act with approval, act alone) with promotion based on eval record.
- **Calibrated confidence:** reliability curves; low confidence auto-escalates.
- Cost and latency budgets; model routing (cheap triage, strong escalation).
- **Exit gate:** the full eval suite passes with the LLM on, including the injection corpus; calibration error reported.

## v0.7 Auditor
**Goal:** GRC value from data the harness already holds.
- Control mapping (ISO 27001, SOC 2, NIST CSF 2.0, CIS Controls) for findings and actions.
- Evidence collector: patch SLAs, approval records, access reviews, log integrity proofs.
- Risk register: likelihood, impact, owner, treatment, aging.
- Policy-vs-reality checker: machine-readable policy rules checked against live data.
- Audit-readiness report; AI-governance mapping (NIST AI RMF, EU AI Act) for the harness itself.
- **Exit gate:** an auditor-style report generated from a scenario run, with every claim traceable to audit-log entries.

## v0.8 Bridge
**Goal:** leave the simulator.
- Connector interface; first adapters: SIEM (Elastic or Splunk), mail (Microsoft 365 or Google), ticketing (GitHub Issues or Jira), cloud read-only (AWS), git (PR creation).
- **Secrets broker:** agents never hold credentials; the gateway mints short-lived scoped tokens per call.
- **MCP gateway and scanner:** proxy for MCP tools plus a static scanner for tool poisoning, over-broad capabilities and shadowing.
- Connector contract tests with recorded fixtures.
- **Exit gate:** SOC and phishing agents run against a real test tenant or lab with read-only access and propose-only containment.

## v0.9 Console
**Goal:** usable by a real team.
- Web dashboard: case queue, evidence view, approvals, audit-chain status, metrics (MTTD/MTTR proxy, false-positive rate, override rate, analyst-hours saved).
- **Replay mode:** re-run any past case against a new agent version; **shadow mode:** agent recommends while humans act, with outcome comparison.
- Slack/Teams approval flow; OpenTelemetry traces.
- Multi-agent case manager: de-duplicate alerts into incidents and route to specialists.
- **Exit gate:** a 2-week shadow-mode pilot in a lab with a written results report.

## v1.0 Release
**Goal:** something others can trust and adopt.
- Hardening: fuzzing the guard and gateway, dependency audit, SBOM, signed releases.
- Published **threat model** and **red-team report** (including attacks that succeeded and how they were fixed).
- Published **benchmark**: accuracy, false-close, injection-obeyed rate, calibration, cost per case.
- Docs: install, operate, write a connector, write an agent, security policy, contribution guide.
- **Exit gate:** external review (at least one outside reviewer) with findings resolved or documented.

---

## After 1.0 (backlog)
- Identity threat agent (impossible travel, MFA fatigue, risky OAuth grants).
- Attack-surface management; deception/honeytoken agent; ransomware-readiness checks.
- Insider-risk and DLP triage with privacy safeguards; DPIA and breach-clock helper.
- SBOM and supply-chain monitoring; vendor-risk agent.
- Agent memory from analyst feedback (feedback treated as untrusted).
- Tabletop-exercise generator; community eval scenarios and leaderboard.
- Multi-tenant mode for MSSPs.

## Risks and mitigations
| Risk | Mitigation |
|---|---|
| Injection bypasses the pattern guard | Pattern scan is only one layer; planner/executor split, taint tracking and approval gates do not rely on detection |
| LLM hallucinated action | Gateway validates every call against schema, allowlist and protected assets |
| Over-claiming novelty | Re-check Vigil, AiSOC and others before each release note |
| Scope creep | Each version has an exit gate; backlog items wait |
| Unsafe real-world use | Propose-only default, lab-first connectors, security policy and disclaimer |
