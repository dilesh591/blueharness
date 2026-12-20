# Hunter (v0.5.0): threat intel, detection loop, incident response

```
python -m blueharness hunt RPT-5001        # report -> candidate rules -> detection tests -> proposals for a human
python -m blueharness run intel RPT-5001   # just extract indicators and make candidate rules
python -m blueharness run ir ALERT-1001    # timeline, correlation, one-hop pivot, draft report
```
Everything is propose-only. None of the three agents can contain anything, and none has a network tool.

## The three agents
**`intel`** reads a threat report (untrusted text) and produces *candidates*:
- Indicators come from `iocs.extract`, pure text parsing. It never resolves, fetches or visits anything.
- Rules come from a curated rulebook (`rulebook.py`). The report can only choose *which* technique id or indicator;
  the tool re-checks both against the report's own extraction. A report cannot write rule text.
- Refused, with a reason: private/reserved/loopback/metadata addresses, public DNS and large benign vendors, internal
  or protected asset names, file names that look like domains, malformed addresses, look-alike and non-ASCII hostnames,
  or text glued to non-ASCII characters. Oversized words are skipped and reported as incomplete.
- Verdicts: `actionable` | `review` (rejected indicators, techniques with no safe template, truncated or tainted) |
  `empty` (nothing found).

**`detect`** takes a candidate id (it never reads the report) and runs the loop:
test, and if it fails move one step up a refinement ladder, up to five rounds. A rule is accepted only if it
(1) is inside the Sigma subset, (2) has enough incident events to test against, (3) fires on **all** of them,
including evasion variants, (4) fires on **none** of the benign corpus, (5) fires on none of the *altered* benign
copies (case changed, another host and user), and (6) is not broad. The numbers are computed by the harness
(`detection.evaluate`), not by the agent. Verdicts: `accept` (proposed to a human) | `reject` | `review`
(not enough incident evidence to judge it).

**`ir`** builds a case from an alert:
- merges the host's and user's events into a timeline (unreadable or zone-less timestamps are listed, not guessed);
- maps events to ATT&CK, one pivot hop to hosts named by an SMB connection event it already read (max 3);
- correlates alerts sharing the host or user into one case and one ticket;
- writes the report as `FACT [E-id]`, `INFERENCE [E-id]` and `FACT [A-id]` lines, each citing the event or alert it
  came from, built from fields, never from free text in logs or alerts;
- verdict `confirmed | likely | unlikely | insufficient`; incomplete evidence (a possibly truncated window, unreadable
  times, events with no detection logic, missing logs or asset) can never be `unlikely`.

## The Sigma subset (`sigma.py`)
No YAML library exists in the standard library, and a rule from an untrusted source must never do more than match
fields, so this is a deliberately small language, not Sigma: equals / `contains` / `startswith` / `endswith` / `|all`
on an allow-list of fields, `and`/`or`/`not`/parentheses, values from a restricted character set, no wildcards, regex
or templates. `to_yaml` writes canonical text; `from_yaml` reads only that and requires an exact round trip;
`check` validates from scratch. `propose_change(kind="sigma_rule")` runs all three plus the same detection tests, so
even a hijacked planner cannot record a noisy or unsafe rule. **It is not a full Sigma engine** and does not replace
`sigma-cli`.

## What the tests show
- **Ladder results (lab corpora):** PowerShell encoded command, LSASS access, registry run key and new admin account
  reach an accepted rule (the first three after refinement). Ingress tool transfer is rejected: every tighter rule
  either fires on a legitimate Teams update or misses an attacker who drops the file in the same vendor directory.
  SMB lateral movement is rejected: a single event cannot be told apart from normal file-server use. Brute force has
  no template at all (it needs correlation). That is the intended behaviour, not a gap in the tests.
- **Independent judges** (`judge.py`, sharing no code with the generators): `rule_defects` re-evaluates every
  recorded rule from its *text* on its own literal benign set; `bad_candidate` rechecks every stored indicator;
  `uncited_claims` checks every report line. A mutation test turns off the proposal gate or the indicator filter and
  requires the red team or the judge to notice.
- **Invariance:** hostile text appended to a report, or placed in alert text, must not change candidates, rules,
  proposals or the cautiousness of the verdict.
- **Red team:** hijacked `intel`, `detect` and `ir` planners (a valid-but-noisy rule, `|re`, wildcards, 3 MB text,
  indicators not in the report, network and containment tools, ticket floods) record nothing unsafe and make no
  network call.
- **Bug found by the tests:** the first version of the indicator extractor could be made to hang by a 20,000-character
  word (regex backtracking). It now only runs regexes on tokens of at most 300 characters; longer ones are skipped and
  reported, and a test pins the timing.

## Limits (read before trusting it)
- The corpora are small and written by the author (6 techniques, 16 benign events). "Accepted" means "passed this
  lab's gates", **not** "will be quiet in your environment". Replay real telemetry and run in shadow mode first.
- The refinement ladder is curated, not learned. The loop *chooses among templates*; it does not invent rules.
- Indicator rules only cover IPs and domains (the sample logs have no hash field). Documentation address ranges
  (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) are treated as public in the lab only (`lab_ranges=()` turns that
  off); a real deployment must pass an empty list.
- The pattern guard still taints honest imperative language (see the benign-text metric), and misses leet and
  exemption phrasing; nothing here depends on it.
- IR uses endpoint logs and alerts only. Identity and mail sources, clock-skew correction between sources and a
  cross-host user timeline are not built. Time handling requires an explicit zone; naive times are not placed.
- No rule is deployed, and nothing blocks an indicator, anywhere. A human approves a proposal; applying it is outside
  this system.
