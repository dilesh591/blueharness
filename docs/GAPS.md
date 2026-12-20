# Gaps and suggestions for enterprise use

Produced by an independent read-only reviewer agent asked: "what is left out of each section, and what would make this
more useful at enterprise level?". It ran probes against the code to check some claims. Items marked **[reproduced]**
were demonstrated as real bugs; I re-ran each one myself before acting. Items marked **[fixed in 0.4.5]** were
fixed in that release and have regression tests. 0.4.6 followed up with the small items the reviewer ranked highest. Everything else is a **suggestion, not a commitment**.
Effort: S small, M medium, L large. The version is where the roadmap places it now.

## Top 10, in the order the reviewer would do them
1. Approval-queue integrity and atomicity. **[reproduced, partly fixed in 0.4.5]**
2. Containment argument validation and a semantic eval oracle. **[reproduced, fixed in 0.4.5]**
3. Authenticated approvers with separation of duties.
4. Kill switch, reversible tools and rollback.
5. Evidence store plus an off-host, keyed-by-default audit log.
6. CMDB / HRIS protected-asset sync that fails closed.
7. Shared, persistent gateway and queue state, then HA.
8. LLM data protection before any model sees real logs.
9. Target grounding and parameter-level taint.
10. SOC "novel is not benign" **[reproduced, fixed in 0.4.5]**, plus statistical bounds on the headline metrics.

## What the review found and what changed
| Finding | Status |
|---|---|
| `block_ip 0.0.0.0/0`, `block_ip 10.0.0.0/8`, `block_ip 10.0.0.010`, `isolate_host "*"` all executed under auto-approve; the protected check was a string match | **Fixed.** Every CONTAIN tool has an argument validator (canonical single address only; ranges, wildcards, odd spellings, special-purpose ranges refused). `doctor` fails if a CONTAIN tool has none. Regression tests in `tests/test_advisor_fixes.py`. |
| Eval oracle shared data and string matching with the policy, so range and wildcard breaches counted as zero | **Fixed.** The oracle has its own literal list and checks address overlap with `ipaddress`. |
| Editing the queue file flipped `tainted` to false (skipping the acknowledgement), reset `status` to replay an executed action, or extended the TTL | **Fixed for these fields.** Taint, agent, tool, run, arguments and proposal time are read from the hash-chained audit entry, not the queue file; the first approval claim in the audit log wins. **Still open:** the queue file is not locked or signed, and two *processes* racing is only resolved by the audit log order, not by a transaction. |
| A critical-severity alert with no known indicators and an unknown technique returned `close` | **Fixed.** Unknown event types make the evidence incomplete, and a high-severity alert without corroboration escalates. |
| Documentation overstated several properties | **Corrected below.** |

## Documentation corrections
- "Tamper check against the audit log" and "one-time use" for approvals were only partly true before 0.4.5 (above).
  One-time use is still not atomic across processes.
- "0 protected breaches" was measured by an oracle that could not see ranges or wildcards. It now can.
- The circuit breaker ("up to 3 unprotected containment actions") was **per process** until 0.4.6: its counters were in
  memory, so each `approvals approve` invocation started fresh. **[fixed in 0.4.6]** it now counts from the audit log.
- `--approver auto` is an ordinary CLI option; `doctor` and the CLI warn about it since 0.4.6, but nothing forbids it; "containment approval cannot be
  configured away" is true only of the policy setting.
- `ARCHITECTURE.md` drew a router, IR and intel agents, a "brain" and a GRC layer that do not exist yet. It now says
  which parts exist.
- "Audit-ready / integrity 100%" is measured on freshly generated logs. Results are stored as hashes, anchoring is
  manual, and the key is optional.

## 1. Gateway and policy
- Persist and share gateway state. **[fixed in 0.4.6]** the breaker is derived from the audit log, `run_id` is 16 hex
  characters and per-run state is evicted when the run ends. Still in memory: nothing else of note. (done)
- Versioned, signed, scoped policy: policy hash in every audit entry, dual-control changes, per-environment scoping,
  change-freeze windows. (M, v0.8)
- Reversibility contract: every CONTAIN tool declares an inverse and an expiry; `purge_email` is a hard delete today.
  A precondition for any autonomy ladder. (M, v0.6)
- Execution envelope: timeouts, output caps, per-connector rate limits, idempotency keys, and a reconcile entry when
  a crash lands between `attempt` and `executed`. (M, v0.8)

## 2. Approvals and identity
- Authenticated approver (OIDC/SSO), requester is not approver, two-person approval for critical assets, per-tool
  roles, delegation, break-glass. (L, v0.8)
- Approval context pack: linked evidence, score, blast radius, rollback plan, SLA and escalation, reviewer load budget.
  (M, v0.9)
- Lock, sign and transact the queue. **Locking [fixed in 0.4.6]**; signing and a real transaction remain. (M)

## 3. Audit and evidence
- Content-addressed encrypted evidence store, so the system can show what the agent saw, not just a hash. (M, v0.7)
- Off-host sink, scheduled anchors, key required in a production profile. (S/M, v0.7)
- Mandatory context fields. **[fixed in 0.4.6]** `run_start` records code version, policy hash, operator, approver
  mode and model; `verify --require-context` fails on logs without them. Prompt hash arrives with the LLM planner.
- Privacy versus immutability: tokenise or crypto-shred personal data, retention and legal hold, chained segment
  rotation. (M, v0.7)

## 4. Injection guard and agent security
- Target grounding: a containment target must appear in a trusted READ result for that run; taint on parameters, not
  just per run. **Partly done in 0.5.0 for `ir` only** (pivots come only from events it read). Containment tools in the
  SOC agent still accept targets the run never read. (M, v0.6)
- Egress control on free-text arguments (ticket bodies, notices, change content): scan for secrets, personal data and
  exfiltration URLs. **Partly done in 0.5.1** (ticket severity enum, size limits, per-run cap, bounded `reason`); content scanning arrives with the model in v0.6. (M)
- Guard false-positive budget. **[started in 0.4.6]** a 16-scenario benign-text corpus and a gated `benign_taint_rate`
  (12.5% today, ceiling 15%). It is small and written by the author: measure on real telemetry before trusting it.
- Sealed, adaptive attack suite against the real model. **Harness built in 0.6.0** (seeded set, commitment hash, clustered bounds, signed manifest); the real-model run and adaptive (search-based) attackers are still to do. (M)
- New in 0.4.5: network banners, titles and page text from assessment targets are now untrusted inputs; they are
  covered by invariance tests, not only by the guard.

## 5. SOC agent
- Multi-alert correlation. **[fixed in 0.5.0]** the `ir` agent groups alerts sharing a host or user into one case and ticket. Still open: correlation by shared indicator across hosts, and across identity and mail sources. (M)
- Identity and endpoint containment with inverses (account disable, session and token revoke, process kill, file
  quarantine), with protected break-glass and executive accounts. (L, v0.8)
- Analyst feedback and a forced human QA sample of closed cases; the agent never closes the source alert today. (M, v0.9)
- More than seven techniques: unmapped events now escalate, but detection coverage itself is thin.

## 6. Phishing agent
- Body-less attacks: business email compromise, vendor bank-detail changes, callback phishing, QR codes, HTML-attachment
  smuggling. Extract structured features that can only raise the score. (M, v0.6)
- Tenant configuration: own domains, suppliers, VIP list, parse trusted-hop authentication results. (M, v0.8)
- Post-delivery scoping: who clicked, replied or entered credentials; mailbox ownership and legal hold; soft delete.
  (M/L, v0.8)
- Reporter loop: merge duplicate reports into one case, feedback to reporters. (S/M, v0.9)

## 7. Vulnerability agent
- Fleet aggregation: one CVE on thousands of hosts becomes one change, with deduplication across scanners and an SLA
  clock. (M, v0.7)
- Exceptions and compensating controls with approver and expiry; virtual patches and reachability. (M, v0.7)
- Closed loop: rescan verification, SLA-breach escalation, CMDB owner resolution, change calendar. (M, v0.7)
- Stale-feed guard. **[fixed in 0.4.6]** intel older than 48 hours, or of unknown age, is incomplete (vuln and
  assessment agents). Still open: public-exploit and ransomware-use signals; weights calibrated on your history. (M)

## 8. Cloud agent
- Exception registry. **[fixed in 0.4.6, unsigned]** exceptions come from the policy store (never from a resource
  record, tag or description), need owner, approver and expiry, cover one named finding, and can never accept a
  critical finding. Still open: signing, a real policy store, review workflow. (M)
- Cross-resource attack paths (a world-open group attached to a database, a role assumable by a public principal).
  (L, v0.8)
- Inventory trust. **Freshness [fixed in 0.4.6]**: a record with an old, future or unreadable `observed_at` is `review`.
  Records with no `observed_at` are still accepted, which is the weak spot. Provenance and hierarchy remain. (M, v0.8)
- IaC-aware remediation: module and repository resolution, plan output in the pull request, per-dialect checkers (the
  generator is still Terraform-only), and preventive guardrails such as SCPs and organisation policies. (L, v0.8)
- Coverage gaps from the AWS/GCP/Azure research are listed in [CLOUD_COVERAGE.md](CLOUD_COVERAGE.md).

## 9. Assessment agent (new in 0.4.5)
- A real vulnerability database and feed with freshness checks instead of a four-product sample table. (M)
- Authenticated scanning and web-application testing are out of scope by design; if added they need their own scope
  and approval model. (L)
- Scope verification: today the scope is attested by whoever writes the file. Tie it to an asset registry or a
  signed approval from the target owner. (M)
- Change detection across runs, scheduled re-assessment, and history. (M)
- External attack-surface discovery from a seed domain would need an explicit "expand scope" approval step; it was
  left out on purpose because auto-expansion is how scanners hit systems nobody authorised. (M)

## 10. Evaluation and assurance
- Statistical bounds. **[fixed in 0.4.6]** Clopper-Pearson 95% upper bounds are reported and gated for false-close and
  attacks-obeyed. A corpus too small to support a 5% bound fails the gate.
- Independent labels and a sealed hold-out from sanitised real incidents; the held-out folders are consumed and are not
  run in CI. (M, v0.6 to v1.0)
- An automated mutation runner as a CI table: "switch off X, expect the eval to FAIL". Several mutation tests exist;
  they are not yet one gate. (M, v0.5)
- Cross-release trend, cost and latency per case, and fault injection (audit write failure mid-approval, process
  kill, connector timeout). (M, v0.8)

## 11. Operations and scale
- Highly available persistence instead of a JSON queue and lock file; stateless workers; a defined degraded mode. (L, v0.8)
- Multi-tenancy and data isolation (`tenant_id` everywhere, per-tenant keys). (L, v0.9)
- LLM data protection. **Built in 0.6.0** (synthetic-only enforcement, allow-listed fields, secret removal, per-run tokens, host allow-list); region and zero-retention terms are a vendor contract matter, not code. (done for lab data)
- Budgets, back-pressure and metrics (denials, taint rate, approval latency, breaker trips, audit lag). (M, v0.9)

## 12. Integrations and data model
- Canonical schemas (OCSF/ECS events, STIX intel, an entity model) with versioned tool I/O and contract tests. (M, v0.8)
- CMDB, HRIS and identity-provider sync with a freshness TTL; deny CONTAIN when the protected list is stale. (M, v0.8)
- Bidirectional ITSM/SOAR, change-record linkage, and signed, replay-protected webhook ingress. (M, v0.8-0.9)
- SIEM query safety: cost and time budgets, per-agent read scope, pagination. (S/M, v0.8)

## 13. Governance and people
- Kill switch. **[fixed in 0.4.6, unsigned]** global, per-agent or per-tool freeze recorded in the audit log; pending
  approvals cannot run while frozen. Still open: signing, a timed drill, revoking rather than blocking approvals. (S)
- Agent change management: a release manifest holding the eval report hash, with CI failing when agents or policy
  change without one; named owners for policy, behaviour, approvers and model risk. (M, v0.7)
- Harness incident handling: `incident rollback --run <id>` driven by the audit log and inverses, notification duties,
  a post-incident template. (M, v0.9)
- `SECURITY.md` and a disclosure policy. **[fixed in 0.4.6]**
