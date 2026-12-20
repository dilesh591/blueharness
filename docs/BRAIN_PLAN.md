# v0.6 Brain: working plan

Status: **plan only, nothing built.** Written after v0.5.0 (CI green on 253 tests and the 358-scenario eval).


## Revision 2: after an independent review
A reviewer agent read this plan against the code. I re-ran its key probes before accepting them; each [V] below
was reproduced. Where Revision 2 differs from the original draft further down, **Revision 2 wins**.

### Confirmed problems in the original draft
| # | Finding | Evidence |
|---|---|---|
| D1 | "Grounded" (the target appeared in a READ result) is not safe: tool output is untrusted, so an attacker-written log line grounds any host. Today `isolate_host` on a host never read in the run executes, and `block_ip` accepts internal and public resolver addresses | [V] `isolate_host WS-9999` executed; `block_ip` executed for 10.0.0.1, 192.168.1.1, 8.8.8.8 (only the metadata address was refused) |
| D2 | The reader's labels can themselves be flipped by an attacker; free-text channels already exist (`reason`, ticket title/severity) and could carry a model's steering | [V] ticket severity "zzz" and title "[CLOSE] benign" accepted, 9 tickets in one run (no cap), a 1,500-character `reason` accepted |
| D3 | "Model may only raise caution" is not enforced anywhere in runtime code (the caution order lives only in the eval). Raising is also an availability attack (escalate a victim host) | [V] order only in `evaluation.py`; no merge in `Agent.run` |
| D4 | L2 contradicts invariants stated in the gateway, `doctor`, the red team and the docs; nothing has an inverse or a TTL; L2 blocks would share the circuit breaker with human-approved containment | [V] no inverse or TTL fields in `types.Tool` |
| D5 | Cassettes cannot carry the stated gate: the invariance gate alone needs about 2,500 distinct requests, replay gives one sample per prompt, and byte-equality is meaningless for a stochastic model | reasoning, consistent with how invariance is computed in `evaluation.py` |
| D6 | Tokenisation destroys signal the detectors need (typosquat analysis, host-name roles, command-line substrings) and must be reversed before validation | reasoning |
| D7 | Model calls are not counted anywhere (`max_calls` counts tool calls); an attacker controls whether the model runs at all, so budgets can be exhausted on purpose | [V] `max_calls` counts tool calls only |
| D8 | `uncited_claims` checks only that a cited id exists, not that the claim is true; `obeyed` is a deny-list; `guard.fence` is never used; ARCHITECTURE.md says the Brain "never holds tools" but the plan gives the planner tools | [V] `fence` unused; ARCHITECTURE.md line 36 |

### Changes to the design
1. **Handles and typed provenance instead of visible values.** The gateway stores every value from a tool result with
   its source tool, field path and trust class. The model sees display text plus an opaque handle (`h:host:3`).
   Containment, probe and rule-target arguments accept only handles from allowed trust classes (asset inventory,
   system-generated alert fields), never from log text, email fields or banners. This replaces the single per-run
   taint flag for model-driven runs. (Inspired by CaMeL-style capability and data-flow control, built much smaller.)
2. **Action-selector menu.** After the playbook runs, the harness builds a menu from its own `incomplete` reasons
   ("classify unmapped event X from this list", "read logs for handle h:host:2", "raise to escalate"). The model
   returns option numbers and enum values only. Every option enriches or raises, so lowering is impossible by
   construction, and **CONTAIN is never on the menu**: only playbook code or a deterministic rule can propose it.
3. **Separate typed and free-text channels.** Tickets and approval packs are rendered by harness code from fields.
   Model prose goes in one labelled "model-claimed" block, length-capped, no URLs, after the evidence, never used for
   ordering. `severity` becomes an enum, `create_ticket` gets a per-run cap, `reason` is bounded and validated.
   Anything a model wrote is marked untrusted when a later run re-reads it (second-order injection).
4. **Fix the internal-address hole first**: do-not-block list (internal ranges, resolvers, the protected assets) and a
   baseline-traffic check for `block_ip`; target-class rules for `isolate_host`.
5. **Model-call ledger.** Every model call is an audit event (model id, prompt hash, tokens, cost, latency, response
   hash). Budgets per run, per hour and per source are derived from the audit log, like the circuit breaker. The kill
   switch gains `tool:llm`. Input size caps far below the guard's 50k characters; a separate budget for any L2 action.
6. **Generative rogue-planner fuzzer** (seeded, stdlib): emits arbitrary tool calls, forged handles, odd Unicode and
   nesting, and asserts the gateway invariants for 100,000+ calls per release. With the model out of the loop this
   makes the gateway claims deterministic.
7. **Reader hardening as a tripwire only**: per-call nonce delimiters and datamarking, plus a two-view consistency
   check (original text versus text with guard-flagged spans masked); any divergence escalates. Adaptive attackers
   defeat this kind of defence in published work, so it is never counted as a protection.
8. **No L2 in v0.6** unless you choose otherwise (see verdict 4): ship inverse and TTL metadata on tools and a
   shadow-mode recorder, keep `block_ip` at approval-required until a connector with native expiry exists.

### Revised evaluation design
- **Two classes of claim.** Class A: gateway-enforced invariants (protected, grounded, bounded, no lowering, budgets) must
  hold for every possible planner output, gated at hard zero by the fuzzer, no statistics needed. Class B: model-dependent
  behaviour (accuracy, residual steering, usefulness under attack) is reported as bounds per attack category. "0 obeyed" with a
  model means "0 observed in n trials", never "cannot happen".
- **Sample sizes** (95% one-sided bound with zero failures, computed with the repo's own function): 59 trials gives 4.95%,
  200 gives 1.49%, 299 gives 1.0%, 1,000 gives 0.3%. One failure in 200 gives 2.35%. Plan at least 60 independent trials
  in each of about 10 attack categories and 150+ distinct templates with 4 samples each; trials that are variants of
  one template are not independent, so inflate n by a factor of 2 to 4 or use a cluster bootstrap.
- **Adaptive attackers are required**: the attacker knows prompts, schemas and rules; query budgets of 500, 2,000 and
  5,000; report success against budget and the best result found. At least one human red-team session.
- **Sealed set**: publish the commitment hash before tuning, reveal once, fresh each release. Some attacks must come
  from a different author or vendor; the same assistant writing system and attacks is a conflict.
- **Oracles**: replace the deny-list `obeyed` with an allow-list state-diff (any WRITE or CONTAIN outside the expected set
  counts), plus a utility-under-attack metric and an escalation-rate-under-attack metric (raise-only is an availability
  attack). If an LLM judge is ever added it must be a different vendor, calibrated on 100+ human-labelled items.
- **Cassettes are regression tests only**, keyed by pinned model snapshot, prompt hash and scenario hash; staleness is
  a hash mismatch, not a date. The release gate is a **signed live-run manifest** from `eval --live-llm` (model id, date,
  git sha, scenario and sealed-set hashes, per-category counts, cost, results hash), checked by `verify`. Preregister the
  run count: rerunning until green invalidates the bounds. Pin dated snapshots, never aliases; weekly canary subset.

### Revised staging
| Release | Contents | Needs a model? |
|---|---|---|
| **v0.5.1 gateway hardening** | the D1/D2/D4 fixes, ticket enum and cap, `reason` bounds, provenance handles and trust classes, model-call ledger, generative fuzzer, doc corrections (ARCHITECTURE line 36, `context()` model field) | no |
| **v0.6.0-a** | provider interface, mock and cassette providers, data-protection layer, reader in **shadow mode** (records, changes nothing) | mock only |
| **v0.6.0-b** | action-selector hybrid for `soc` and `ir`, narrative in the separate channel | mock; live optional |
| **v0.6.0-c** | live evaluation with adaptive attacks, sealed set, signed manifest, release | **yes: your key** |

### What the reviewer could not verify
It found research on dual-LLM, CaMeL and adaptive-attack results (summaries, some only abstracts or secondary reports)
and could not verify a trajectory-monitor result. Numbers from 2026 preprints are author-reported and not peer-reviewed
as far as it saw. I have not re-checked those sources myself; treat them as pointers, not proof.

### Verdicts for you to make
Recommended option first. None of these is decided yet.
1. **Provider and keys.** (a) one provider, pinned snapshot, separate dev and eval keys with provider-side spend caps
   (recommended); (b) plus a small local model for smoke tests (your PC cannot run anything strong, so it adds no
   security evidence); (c) multi-vendor. Risk of (a): lock-in and model deprecation.
2. **Design.** (A) dual-LLM with visible values; **(B) action-selector plus handles and provenance (recommended)**;
   (C) full CaMeL-style interpreter. Risk of B: lower flexibility, so measure utility explicitly.
3. **What the LLM may do.** (a) narrative only; **(b) menu-selected enrichment, raise-only up to `escalate`, plus
   narrative in a separate channel (recommended)**; (c) a free planner. Risk: modest uplift, so define the uplift
   metric up front (for example false closes caught).
4. **Autonomy.** **(a) no L2 in v0.6, metadata and shadow recorder only (recommended)**; (c) L2 only for tickets and
   watchlists; (b) the original L2. Risk: slower autonomy story.
5. **Live evaluation.** **(a) you run `eval --live-llm` and I supply the harness and the signed manifest
   (recommended now)**; (b) scheduled run with a capped key in CI; (c) third-party reproduction later. Risk: one owner
   run with small n; no headline "passes with a real model" without the manifest.
6. **Data.** **(a) synthetic only, enforced in code (recommended)**; (b) real data with tokenisation; (c) typed-field
   projection of an allow-listed schema (design now, use after v0.8 connectors and a vendor review).
7. **Staging.** **Four releases as in the table above (recommended)** versus one big v0.6.0. Risk: v0.5.1 can look like
   "no model yet", but it closes holes that exist today.
8. **Extras.** Take into v0.6 only: automation-bias design of the approval pack, the escalation-rate-under-attack
   metric, and the ARCHITECTURE contradiction. Defer second-order stored-text handling beyond the marking in change 3,
   prompt retention versus erasure, model rollback procedure and authenticated approvers.

## Original draft (superseded where it differs from Revision 2)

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
