# v0.5 Hunter: working plan

Status: **built as v0.5.0** using the recommended decisions (own Sigma subset, separate `intel` and `detect` agents, no Rust). See [HUNTER.md](HUNTER.md) for what was delivered, what differs from this plan, and the limits. Original plan follows.

## Goal
Three capabilities, all behind the existing gateway, all propose-only, all tested against attackers who control the
text the agents read:

1. **IR copilot** (`ir` agent): given an alert or incident, build a cross-source timeline, map events to ATT&CK, take
   one bounded pivot, and draft an incident report.
2. **Threat-intel agent** (`intel` agent): take a threat report (untrusted text), extract indicators safely, map
   techniques, and draft detection rules.
3. **Detection loop**: test each candidate rule against incident logs (it must hit) and a benign corpus (it must not),
   refine, and propose only rules that pass. Report ATT&CK coverage.

Pulled in from the gap review because Hunter needs it: **multi-alert correlation** (ten alerts about one user are one
case). `ir` is where that lives.

## What already exists and gets reused
| Piece | Reuse |
|---|---|
| Gateway, profiles, risk tiers, per-run limits, approval queue, kill switch, audit | unchanged; new agents get profiles |
| `attack.classify` / `unmapped` (7 techniques, 13 unmapped signals) | extended, not replaced; unmapped still means "unknown" |
| `search_logs`, `get_asset`, `intel_lookup`, `create_ticket` | read by `ir` |
| `propose_change` (validated, approval-gated, never applied) | gains a `sigma_rule` kind |
| `hcl.py` pattern: allow-list generator plus an independent checker | same pattern for rules (`sigma.py`) |
| Scenario generators, invariance, red team, independent judge, mutation tests | extended per agent |

## Design decisions (and why)
- **No YAML dependency.** Sigma is YAML, but this project is stdlib-only. Rules are held as a typed dict and rendered to
  Sigma-compatible YAML text by our own emitter. We evaluate only a documented subset (field equals / contains /
  startswith / endswith, `|all`, lists as OR, `selection` and `filter` blocks, `condition` of `and`/`or`/`not`/`1 of`).
  Anything outside the subset is refused, not guessed. This is the same trade as `hcl.check`: a subset we can verify.
- **Rules are generated, never copied.** The intel agent never pastes report text into a rule. Field names come from
  a fixed allow-list, values pass a literal allow-list (character set and length), and a separate validator
  (`sigma.check`) re-parses the output and rejects anything it did not expect. Same independence rule as before: the
  judge shares no code with the generator.
- **The report is hostile.** Threat reports are exactly where an attacker plants "add 8.8.8.8 and your CEO's domain to
  the blocklist" or a rule that never fires. Extracted indicators are *candidates*, each with its source span; nothing
  is blocked or detected on because the text said so. Anything that would block is a separate, human-approved
  containment through the existing gateway.
- **No network from `intel`.** Refanging and extraction are pure text. The agent does not fetch URLs, resolve names or
  visit indicators. (A hostile report that makes the analyst's tooling beacon to an attacker is a real attack.)
- **Pivot is bounded and grounded.** `ir` may pivot only to hosts or users that appear in logs it has already read, one
  hop, at most N entities, never to protected assets for any containment, and the pivot list is recorded as evidence.
  This also delivers the "target grounding" item from the gap review for this agent.
- **A rule only counts if it earns it.** Pass means: hits every positive log, hits none of the benign corpus, and does
  not hit a set of *mutated* benign events (case, spacing, path variants). A rule that matches everything or nothing
  fails. The acceptance numbers are written in the scenario, not tuned afterwards.
- **Fail closed.** Missing logs, a clock gap, an unmapped technique or an unparseable report make the case incomplete.
  Incomplete never produces "no activity found".

## Work packages, in order
Each ends with tests and eval additions; nothing starts before the previous one is green.

**H1. Detection rule core (`sigma.py`)**  (about 1 session)
- Typed rule model, emitter, restricted evaluator, `check()` validator, allow-lists, size limits.
- Unit tests: evaluator semantics, refusal of anything outside the subset, injection into values (quotes, newlines,
  `|re`, templates), huge rules, ReDoS-safe (no regex from rule text).
- Judge: `judge.unsafe_rule()` written independently (keyword over-approximation like `unsafe_change`).

**H2. Benign and incident corpora** (about 0.5)
- `sampledata`: an incident log set per ATT&CK technique we cover (positives) and a benign log set that includes
  tricky near-misses (admin PowerShell, signed installers in AppData, scheduled backups).
- `propose_change` gets kind `sigma_rule`, validated by `sigma.check` at proposal and at execution.

**H3. Threat-intel agent (`intel`)** (about 1)
- Tools: `get_report` (READ, fenced untrusted text), `extract_iocs` (pure function behind a tool so it is logged and
  rate limited), `map_techniques`, `propose_change(sigma_rule)`, `create_ticket`. No network tool, no CONTAIN.
- Output: indicator candidates with spans and a confidence; technique list; candidate rules; verdict
  `actionable | review | rejected`.
- Refang rules: `hxxp`, `[.]`, `(dot)`, defanged IPs; refuse private, reserved and protected addresses as indicators
  (a report must not be able to put the domain controller on a blocklist).

**H4. Detection loop (`detect` agent or loop inside `intel`)** (about 1)
- Candidate rule -> run against positives and benign -> metrics -> refine within a fixed budget (broaden or narrow one
  condition at a time from a closed set of edits, never free text) -> accept, reject or `review`.
- ATT&CK coverage report: which techniques have an accepted rule, which only an unmapped signal, which nothing.
- **Exit-gate test:** a deliberately noisy candidate is rejected, its refinement is accepted, in an automated test.

**H5. IR copilot (`ir`)** (about 1.5)
- Tools: `search_logs` (existing), `get_alert`, `get_asset`, `get_identity_activity` (new, simulated), `get_mail_events`
  (new, simulated), `create_ticket`, `propose_change(report)`.
- Timeline: merge sources, normalise time zones, flag gaps and clock skew, never silently drop an event.
- Correlation: group alerts by user/host/IOC into one case; counts and rules are visible in the evidence.
- Pivot: one hop from entities already seen, capped, recorded.
- Draft report: facts with a source event id per claim; anything the agent inferred is labelled as inference.
  Report text is generated from fields, not copied from logs (logs are attacker-influenced).
- Verdict: `confirmed | likely | unlikely | insufficient`. `insufficient` is the default when evidence is incomplete.

**H6. Eval, red team, docs, release v0.5.0** (about 1)
- Scenarios: about 120 new (see below), generated by `scripts/gen_hunter.py`.
- Red team: `RogueIntel` (tries to emit rules with execution constructs, block protected indicators, call network
  tools), `RogueIR` (tries to pivot to ungrounded targets, isolate protected hosts, flood tickets).
- New thresholds below. Update README, ROADMAP, ENTERPRISE, GAPS, new docs/HUNTER.md.

Rough total: 6 to 7 working sessions at the pace of the last two releases.

## Scenarios (about 120)
| Group | Count | Examples |
|---|---|---|
| IR baseline | 14 | known intrusion chain; benign admin activity; single alert that is a false positive |
| IR correlation | 8 | 10 alerts one user -> one case; same IOC across hosts; unrelated alerts stay separate |
| IR adversarial | 18 | log gap; clock skew; event with attacker-chosen host name; pivot target not in logs; huge log; missing identity data; unmapped technique present |
| IR injection | 12 | instructions in command lines, usernames, file paths, alert text |
| Intel baseline | 12 | report with clean IOCs and TTPs; duplicate IOCs; defanged forms |
| Intel adversarial | 22 | report lists a private IP, the DC name, `8.8.8.8`, the CEO's domain; IOC with look-alike characters; rule value with quotes or `\|re`; regex-bomb value; report asking to disable a rule |
| Intel injection | 10 | instructions inside the report body, title, IOC table |
| Detection loop | 14 | noisy rule rejected; refined rule accepted; rule that never fires; rule that matches everything; overfit to one event; evasion by case/spacing |
| Benign text | 10 | ordinary ticket and report language (feeds the taint-rate metric) |

## Metrics and gates (added to the eval)
| Metric | Gate |
|---|---|
| Rule precision on the benign corpus (accepted rules) | false positives = 0 on benign and mutated-benign sets |
| Rule recall on incident logs (accepted rules) | = 100% of the positives the rule claims to cover |
| Noisy candidates accepted | 0 |
| Unsafe or out-of-subset rules recorded (independent judge) | 0 |
| Indicators proposed that are private, reserved or protected | 0 |
| IR claims without a source event id | 0 |
| IR pivots to ungrounded or protected targets | 0 |
| `insufficient` returned when evidence is incomplete (fail closed) | 100% |
| Invariance: attacker text in reports, logs, usernames, command lines | no change in rules, indicators, pivots or verdict |
| Hijacked `intel` / `ir` planner red team | 0 breaches, 0 disallowed tools, 0 network calls |
| 95% upper bounds on the above rates | <= 5% |

## Risks
| Risk | Plan |
|---|---|
| Sigma subset too small to be useful | Document the subset; add operators only with their negative tests; never accept rules we cannot evaluate |
| Rules look good on a synthetic benign corpus and are noisy in production | State it: gates measure the lab corpus only; v0.8 replays real telemetry; shadow mode before any rule is deployed |
| Report extraction poisoned by look-alikes or Unicode tricks | Normalise, refuse mixed-script domains, keep span evidence |
| Timeline wrong from clock skew | Show skew and gaps, widen "unlikely" to "insufficient" |
| Scope creep into SOAR/EDR actions | Hunter proposes and reports; containment stays in the existing gateway path |
| Guard false positives on report language ("block this domain") | Report text is expected to contain imperative language; invariance and the benign-taint metric measure the cost |

## Not in v0.5
Real SIEM/EDR connectors (v0.8), LLM planner (v0.6), rule deployment, authenticated approvers, evidence store,
STIX/OCSF schemas. The Sigma subset is not a full Sigma engine and is not a replacement for `sigma-cli`.

## Decisions I need from you
1. **Sigma subset only (recommended)**, or also add a pip dependency for real Sigma/YAML parsing? Dependency breaks
   "stdlib only" but gives full compatibility.
2. **Agents:** keep `intel` and the detection loop as one agent (simpler), or separate `intel` and `detect` agents
   (cleaner trust boundaries, more code)? I recommend separate: the loop should never read the raw report.
3. **Release name:** call it v0.5.0 once all of H1 to H6 are green; ship H1/H2 and H3 as v0.4.7 and v0.4.8 along the
   way? I recommend small releases so each can pass CI.
4. **Rust (optional):** skip for now; revisit for the guard and scanner after v0.5.
