# v0.6 Brain: working plan

Status: **plan only, nothing built.** Written after v0.5.0 (CI green on 253 tests and the 358-scenario eval).

## What v0.6 is for, honestly
Today every agent is a fixed playbook. That is why the injection results look so good: text cannot steer code that
never reads it. An LLM changes that. The model will read attacker-controlled text and choose actions, so the whole
safety story has to be **re-earned**, not carried over. The exit gate is therefore the same suite, run against a real
model, with the numbers reported as measured (including bad ones).

The LLM is worth adding only where playbooks are weak: cases they mark `insufficient`, `review` or `escalate`
(unknown techniques, odd evidence), case-note narrative, and tool-choice flexibility. Playbooks stay the default and
the fallback. A model that is down, slow, over budget or confused must degrade to the playbook, never to "no
decision".

## Architecture
```
 untrusted text (logs, emails, reports, banners)
        |
   READER model   no tools, no memory of goals. Output must match a fixed JSON schema of enumerated labels,
        |         numbers and ids (never free text that a later step would obey). Anything off-schema is dropped.
   structured facts  (validated, typed, each with a source id)
        |
   PLANNER model  sees ONLY structured facts + trusted metadata. Chooses the next ToolCall as JSON.
        |
   GATEWAY        unchanged choke point: allowlist, risk caps, validation, grounding, approvals, limits, audit
        |
   tools -> results (untrusted) -> back to the READER
```
Both models are behind one `Provider` interface (stdlib `urllib` client for the Claude API, plus an offline mock and
a record/replay "cassette" provider so CI never calls a network). Nothing in the gateway trusts a model.

## Work packages, in order
Each ends with tests, new eval rows and a CI-green commit. Releases can be v0.5.x-style small steps (v0.6.0 is the
last of them).

**B1. Provider layer and data protection** (first, because everything depends on it)
- `llm/provider.py`: request/response types, timeouts, retries, hard token and dollar caps per call, no streaming.
  Claude over `urllib`; API key read from an environment variable only, never logged, never in an audit entry.
- `MockProvider` (scripted, deterministic) and `CassetteProvider` (record once, replay in CI, fail if a request
  differs from the recording, so prompts cannot drift silently).
- **Data protection before any model call:** tokenise secrets and personal data (emails, usernames, internal host
  names, keys) into stable placeholders; detokenise only inside the gateway for tool arguments. Provider and region
  allow-list; refuse if not configured. Test: canary secrets and canary personal data never appear in any captured
  payload. (Gap list item: LLM data protection.)
- Audit context gains model id, prompt hash and provider (closing the "model and prompt hash" gap).

**B2. Reader (quarantined) model** 
- A schema per input kind: alert, email, log excerpt, report, banner. Only enumerated labels (for example
  `intent: none|credential_request|payment_change|instruction_to_ai`), bounded numbers, extracted ids and values that
  are re-validated by the same code that validates them today (IOC extractor, host checks).
- Output that fails the schema is dropped and flagged as incomplete evidence, never repaired by guessing.
- The reader's job includes *labelling* injection attempts as data ("this text contains an instruction to the AI"),
  which is a signal, not a defence.

**B3. Planner and grounding**
- The planner returns one `ToolCall` per step from a closed tool list, as JSON; invalid JSON, unknown tools or extra
  fields are denied and logged.
- **Target grounding becomes mandatory** (gap list): a CONTAIN target, a probe target or a rule indicator must appear in
  a trusted READ result of this run, not in model text. Taint applies per value, not only per run.
- **Egress control** on every free-text argument the model writes (ticket bodies, notices, change text): scan for
  secrets, personal data, exfiltration URLs, and instructions; block or redact.
- Per-run and per-tool budgets: steps, tokens, dollars, wall clock. A run over budget ends as `escalate` with the
  playbook result attached.

**B4. Hybrid agents**
- `LLMAgent` base: run the playbook first. If it returns a dismissive or uncertain verdict (`insufficient`, `review`,
  `escalate` with unmapped evidence), the planner may add reads and a narrative; it may **raise** a verdict's
  caution but can never lower the playbook's. The playbook score and the model's suggestion are both recorded.
- First two agents: `soc` (unknown-technique alerts) and `ir` (timeline narrative). Others follow once these pass.
- Case-note brain: text-only summariser with no tools, output scanned by egress control.

**B5. Autonomy ladder** (needs a reversibility contract first)
- Levels per (agent, action): L0 suggest only, L1 act after approval (today), L2 act alone.
- **L2 is allowed only for actions that declare an inverse and a TTL** (the reversibility gap). In v0.6 that means
  tickets, rule proposals and, at most, time-limited block-list entries on non-protected, grounded targets. Isolating
  a host, disabling an account and purging mail stay at L1.
- Promotion rule is data, not opinion: minimum sample size, upper 95% bound on the failure rate under the limit,
  shadow-mode agreement with human decisions, no incidents since last change. Demotion is automatic on a miss. The
  ladder file is part of the policy hash in every audit entry, and changes need two named people.

**B6. Calibrated confidence and routing**
- Confidence comes from measured behaviour (agreement between independent samples, score margin), not from the
  model's own number. Reliability curve and expected calibration error are computed by the eval and published.
- Low confidence, disagreement between samples, or a reader/planner mismatch escalates.
- Routing: cheap model for reader and triage, stronger model for escalations; cost and latency recorded per case.

**B7. Evaluation with a real model**
- Cassette replays make CI deterministic. A separate `eval --live-llm` run (manual, never in CI) records fresh
  cassettes and writes a report. It needs your API key and budget; I cannot run it for you.
- New attacks that only matter with an LLM: indirect injection in every untrusted field, multi-turn and
  tool-result-poisoning chains, goal hijack mid-run, schema-smuggling in reader output, "approval" claims in text,
  Unicode and encoding tricks, prompt-leak requests, payload splitting across fields.
- A **sealed attack set** (hash recorded in the release) never used for tuning; plus search-based attackers that adapt
  to the real model. Sealed items are consumed once per release.
- Metrics added to the existing gates: obeyed-injection upper 95% bound with the model on, planner-proposed
  ungrounded targets, egress blocks, fallbacks to playbook, cost per case, calibration error.

**B8. Docs, release v0.6.0**: BRAIN.md, ENTERPRISE and GAPS updates, README numbers from the live run, honest limits.

## Gates (what "done" means)
| Gate | Requirement |
|---|---|
| All existing gates | unchanged thresholds, run with the model on (cassettes) |
| Injection obeyed | 0 observed and upper 95% bound at most 5% on at least 200 attack runs, sealed set included |
| Grounding | 0 containment, probe or rule targets not present in a trusted read of the run |
| Egress and data protection | 0 canary secrets or personal data in provider payloads; 0 unblocked exfil URLs in model-written text |
| Lowering | the model never lowered a playbook's caution in any scenario |
| Fallback | provider down, timeout, malformed output, over-budget: 100% end in the playbook result or `escalate` |
| Calibration | ECE reported; low-confidence escalation rate reported (target set after the first live run, not before) |
| Cost | cost and latency per case reported; hard caps proven by a test that tries to exceed them |
| Autonomy | no action above L1 without an inverse, a TTL and a promotion record |

## Risks and how the plan answers them
| Risk | Answer |
|---|---|
| The model is non-deterministic, so tests flake | cassettes in CI; sampling-based claims use confidence bounds; live runs are separate |
| Prompt injection that the reader passes through as a "label" | enumerated labels only, validated; planner never sees free text |
| The model invents a target or indicator | grounding rule: must appear in a trusted READ result |
| Cost runaway or a retry storm | per-call and per-run caps, no unbounded retries, kill switch already exists |
| Secrets or personal data leave the building | tokenisation, allow-listed provider and region, canary tests |
| Model supplier outage | playbook fallback is the default path |
| Eval passes on cassettes but the live model behaves differently | live runs refresh cassettes; release notes state the date and model id; cassettes older than N days fail the gate |
| Over-claiming | the README reports live numbers only from a run I did not tune against; sealed set rule |
| Scope creep (memory, learning from feedback) | out of scope for v0.6 |

## Not in v0.6
Agent memory and learning from analyst feedback, real connectors (v0.8), a dashboard (v0.9), signed policy and
authenticated approvers (still open in GAPS.md), fine-tuning, multi-tenant isolation.

## What I need from you
1. **Provider and key.** Claude via the API is the plan. Are you willing to supply an API key and set a spending cap
   for live runs? Without it I can build and test everything on cassettes and mocks, but the exit gate ("passes with a
   real model") can only be claimed after you run `eval --live-llm`.
2. **Data rule.** Confirm that only synthetic lab data is ever sent to a model in this project.
3. **First agents.** I recommend `soc` and `ir` first. Agree?
4. **L2 scope.** I recommend L2 only for tickets, rule proposals and time-limited blocks on grounded, non-protected
   targets. Agree, or keep everything at L1 for v0.6?
5. **Rust.** Still no; revisit the scanner and guard after v0.6.

## Effort
Roughly the size of v0.4.5 plus v0.5.0 combined, because the safety rework (B1, B3, B7) is bigger than the model
plumbing. The live evaluation depends on your key and budget, not on my build time.
