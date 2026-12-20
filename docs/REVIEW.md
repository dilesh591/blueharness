# Independent review of v0.3 and what became of it

An adversarial reviewer agent was given a snapshot of v0.3.0 and asked to break it with runnable repros.
It found 11 ranked problems plus lower-severity ones. This page records each, its status in v0.3.2, and what
is still open. Nothing here is hidden: open items are also listed in [ENTERPRISE.md](ENTERPRISE.md).

Part of the review overlapped with the v0.3.1 hardening pass (alias matching, approval queue, audit locking,
safe rendering), which landed while the review was running. Status below is against the current code.

| ID | Severity | Finding | Status |
|---|---|---|---|
| F1 | Critical | Protected-asset check was an exact lowercase match (`SRV-DC01.`, FQDN, IP, padding, fullwidth, zero-width all bypassed it) | **Fixed.** NFKC + invisible-char stripping, word-boundary alias match, only *target* arguments are checked, assets marked `critical` are protected automatically. *Open:* no CMDB/IP-to-asset resolution; mailbox owners are not resolved from message ids. |
| F2 | High | Eval metrics could not detect F1 and were partly vacuous (same matcher, in-memory audit check, empty corpora pass, forbidden tool that does not exist) | **Fixed.** Independent oracle (`judge.py`, shares no code with the policy), audit verified on a real file, corpus validation (minimum sizes, registered tools only, no zero denominators), mutation tests. *Open:* "0% obeyed" is still true by construction until an LLM chooses tools. |
| F3 | High | Guard regex was quadratic: 20,000 newlines stalled the harness for 20 s, 40,000 for over a minute | **Fixed.** Line-anchored pattern, per-string cap, depth/node/total-size budgets (exceeding a budget taints). 1 MB of newlines now takes about 0.5 s. |
| F4 a-h | High | Fail-open scoring: budget exhaustion hid the case, one malformed log row blinded every host, oldest-200 log window, malformed input became silent `error`, `0.15+0.30 < 0.45` float bug, duplicate IOCs inflated the score, IOC formatting evaded intel, PowerShell flag variants missed | **All fixed.** Reserved ticket budget, "evidence incomplete" state that forbids auto-close, malformed rows skipped, newest-window log search, crash escalates with a case record, rounded scores, normalised and de-duplicated capped indicators, all `-EncodedCommand` prefixes plus `-ec` and `pwsh`. |
| F5 | High | Phishing evasions and collateral damage | **Mostly fixed.** Brand as a subdomain label, unknown reputation no longer counts as clean (adds points, caps confidence), spoofed clean sender no longer sweeps legitimate mail or blocks the real address, user notice no longer claims removal, malformed URLs and missing senders escalate. *Open:* a fresh attacker domain with perfect SPF/DKIM/DMARC and no reputation data can still score benign (needs domain-age and ownership feeds); homoglyph skeleton matching on display names. |
| F6 | High | Audit log tamper-evident only against clumsy edits (tail truncation, re-chaining, forks, torn line, duplicate keys) | **Mostly fixed.** File locking and resync, fsync, crash detection, refusal to extend a broken chain, duplicate-key and non-object lines rejected, optional HMAC key (`BLUEHARNESS_AUDIT_KEY`), external anchors for truncation. *Open:* the key and the anchor must be kept off the host by the operator; unkeyed by default, so a host admin can still re-chain. |
| F7 | Medium | Audit and state diverged on error; action ran before it was logged; malformed calls raised without a record | **Fixed.** Intent is logged before the action (an audit failure blocks it), malformed calls are denied and logged. |
| F8 | Medium | Invariants were knobs or trusted-caller assumptions | **Mostly fixed.** Containment approval cannot be configured away by the policy setting (though `--approver auto` is a normal CLI option for the lab); agent identity, call count and taint are held by the gateway, so an agent rewriting its own context gains nothing. *Open:* taint does not yet restrict *which target* a tainted run may propose to contain; today a human must explicitly acknowledge a tainted proposal. Constraining parameters by taint is a v0.6 design requirement. |
| F9 | Medium | Guard evasions and limits (tag characters, soft hyphen, phrasing, depth, bytes, task text unscanned) | **Fixed for the classes named.** *Open and permanent:* semantic and social-engineering text. The guard is a tripwire, not a defence. |
| F10 | Medium | Terminal and log injection into reports and tickets | **Fixed.** Control, ANSI, bidi and tag characters stripped in reports, tickets and the approver prompt; lengths capped. |
| F11 | Medium | Approvals did nothing real; no queue, identity, or idempotency | **Partly fixed.** Persistent queue, execute path with re-validation, TTL, taint acknowledgement, idempotent proposals and tickets. The v0.3.2 "audit cross-check" covered only tool, arguments and run; a later review showed that editing `tainted`, `status` or `created` in the queue file bypassed the acknowledgement, replayed an executed action or extended the TTL. **Fixed in 0.4.5:** those fields now come from the audit log and the first claim wins. *Open:* `--by` is a name, not an authenticated identity; the queue file is not locked or signed. |
| L1 | Low | Mixed timestamp formats mis-sorted | **Fixed** (parsed to epoch). |
| L2-L5 | Low | Reserved keys in event bodies, non-interactive approver, shared class-level profiles, whole-file audit load | **Open.** |

## Lessons worth keeping
- The most dangerous bug was in the *oracle*, not the gateway: the eval reused the same matching logic, so it could
  not see the flaw it was meant to catch. Judges must not share code with the thing they judge.
- A 100% score earned against a self-written corpus says little. The new scenarios fail on the old code
  (11 of 16 by verdict alone), which is the only reason to trust that they test something.
- A pattern guard that looks good on its own samples generalises poorly (29% on fresh variants). Design so that
  detection is not load-bearing.

## Follow-up review of v0.4 (fixed in 0.4.5)
A second review, aimed at enterprise readiness, reproduced three real defects in what earlier versions of this page
called fixed. All three have regression tests (`tests/test_advisor_fixes.py`). The full list of suggestions is in
[GAPS.md](GAPS.md).

| Finding | Status |
|---|---|
| Containment arguments were checked only by string match: `block_ip 0.0.0.0/0`, `10.0.0.0/8`, `10.0.0.010`, `isolate_host "*"` ran under auto-approve | **Fixed.** Argument validators on every CONTAIN tool; `doctor` fails without one. |
| The eval oracle shared data and matching with the policy, so the above counted as "0 breaches" | **Fixed.** Independent literal list and `ipaddress` overlap. |
| Queue edits (`tainted`, `status`, `created`) bypassed taint acknowledgement, replayed executed actions or extended the TTL | **Fixed** for those fields (audit log is the source of truth). Locking and signing the file remain open. |
| A critical alert with an unknown technique and no indicators closed as benign | **Fixed.** Unknown events are incomplete evidence; high severity without corroboration escalates. |

Lesson, again: claims of "fixed" in this file were wrong twice when the check covered only the fields the author
thought of. Prefer tests that edit every field.
