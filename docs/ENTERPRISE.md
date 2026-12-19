# Using BlueHarness in a real enterprise: an honest assessment

See also [REVIEW.md](REVIEW.md) for the independent review of v0.3 and the status of each finding.

BlueHarness today is a **safety harness prototype running on a simulated environment**. Everything below
separates what exists, what is missing, and what would actually make it useful.

## What is real today
- A single gateway that every tool call must pass: allowlists, risk tiers, protected assets (with alias,
  case and Unicode normalisation), approval gate, batch limits, circuit breaker, proposal-flood cap.
- Taint tracking: untrusted content that looks like an injection blocks auto-close and gates write actions.
- A hash-chained audit log with file locking, crash detection and external **anchors** for truncation.
- A persistent approval queue: named approver, expiry, one-time use, tamper check against the audit log,
  explicit acknowledgement for tainted runs.
- An eval suite that does not rely on detection: decision invariance and a compromised-planner red team,
  each with a negative control that proves the check can fail.

## What is NOT real yet (do not rely on these)
| Area | Reality today |
|---|---|
| Connectors | None. All data is simulated. No SIEM, EDR, mail or ticketing integration. |
| Approver identity | `--by` is a free-text name, not authentication. Anyone with shell access can type any name. |
| Protected assets | A static list in code. Not synced with a CMDB or asset inventory, so it goes stale. |
| Audit anchor and key | You must store the anchor and `BLUEHARNESS_AUDIT_KEY` off the host yourself. Unkeyed by default, so a host admin can re-chain the log. |
| Detection accuracy | Scoring weights are hand-set on synthetic data. They say nothing about your environment. |
| Injection guard | Pattern based. On fresh variants it caught 29% before hardening and 57% after; the rest are semantic or social-engineering text it cannot catch. It is a tripwire, not a defence. |
| LLM | Not integrated. The agents are deterministic playbooks. LLM-specific risks are unmeasured until v0.6. |
| Scale/ops | Single process, JSON file queue, no HA, no metrics, no retries or idempotency keys. |
| Data protection | No PII redaction or data-residency controls (matters once an LLM provider sees logs). |
| Mailbox protection | `purge_email` is checked by message id only; protecting an executive's mailbox needs id-to-mailbox resolution in the connector. |
| Phishing reputation | A fresh attacker domain with clean SPF/DKIM/DMARC and no reputation data can still score benign. It needs domain-age and ownership feeds. |
| Vulnerability inputs | KEV and EPSS are static sample data; a real feed needs daily refresh and a stale-data alarm. The scanner is trusted for finding-to-host mapping. Weights were set by hand on five fixtures, so tier boundaries are untested against your history. |
| Cloud inputs | `data_class` and `dependents` come from an inventory field you must keep accurate; blast radius is a count, not an attack-path graph. Resources are assessed one at a time, so a risky combination across resources (a world-open group attached to a database) is not yet detected. |
| Terraform | `hcl.check` validates a subset of the language, not `terraform validate`. Generated code is a starting point for a reviewer: it does not know your module layout, state, or import needs, and a security-group fix can lock admins out if applied unreviewed. |
| Taint and targets | A tainted run can still choose the containment target. A human must acknowledge it; constraining parameters by taint is v0.6 work. |

## Honest ways to make it useful (ordered by value)
1. **Read-only connectors first, against your real data.** Wire one SIEM and one mail system read-only.
   Value comes from enrichment and case notes before any action. This is the largest piece of real work.
2. **Shadow mode for weeks before any action.** Record what the agent would have done, compare to analyst
   decisions, and measure disagreement. Promote an action type to "propose" only with evidence from your own
   cases, then to "act alone" only for narrow low-risk cases.
3. **Real approval identity.** Put approvals behind SSO (Slack/Teams/ServiceNow), with roles, two-person
   rule for critical assets, and a reviewer-load budget so humans are not buried.
4. **Sync protected assets from the CMDB** (domain controllers, executives, crown-jewel systems, production
   databases), and fail closed if the list cannot be loaded.
5. **Externalise the audit trail.** Ship entries and anchors to append-only storage (object-lock bucket,
   SIEM, or a second host). Treat the local file as a cache.
6. **Credential broker.** Agents never hold keys; the gateway mints short-lived scoped tokens per call.
7. **Measure on your own history.** Replay past incidents, calibrate confidence, and track false-close
   rate, analyst-override rate and time saved. Publish those internally; do not trust the demo numbers.
8. **An organisational kill switch and an owner.** Decide who is accountable when the agent is wrong, how
   it is paused in one command, and what the rollback is for each action.
9. **Privacy and vendor review before an LLM sees any log.** Redaction, retention, regional processing.

## What is not realistic for a small open-source project
- Vendor-grade detection content and threat-intel feeds (integrate them, do not rebuild them).
- SOC 2/ISO-certified hosted operation and 24/7 support.
- Guaranteeing safety against a determined adversary. The honest claim is narrower: with the gateway,
  a hijacked planner cannot touch protected assets, cannot use tools outside its profile, and is
  rate-limited, but a human who approves everything can still approve a bad but unprotected action.

## Recommended rollout
1. Lab with synthetic data (today).
2. Read-only on real data, shadow mode, no write access.
3. Propose-only for narrow actions, named approvers, anchors stored off-host.
4. Limited autonomy for reversible, low-blast-radius actions after measured evidence, with the circuit breaker.
