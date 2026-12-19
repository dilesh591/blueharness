# Reconnaissance and vulnerability assessment (`va` agent)

```
python -m blueharness assess 192.0.2.20                  # simulated network, default
python -m blueharness assess https://www.lab.example/
python -m blueharness assess 10.0.0.10                   # refused: outside the authorised scope, zero probes
python -m blueharness assess app.example.com --live --scope-file my-scope.json    # real packets, see below
```

Give it **one** IP address, host name or URL. It first checks that the target is inside an authorised scope, then
maps the externally visible surface and reports weaknesses. It is an attack-surface mapper and hygiene checker, **not
a penetration test**: it never exploits, never sends payloads, never guesses credentials, never fuzzes and never crawls.

## What it does
1. **Authorisation gate.** The target must be inside the scope (see below) or the run ends with verdict `refused` and
   no packet is sent.
2. **Resolve** the name and re-check every address it resolves to.
3. **Port scan** a fixed list of 45 common service ports (TCP connect only).
4. **Passive banners** from non-web ports: it reads what the service volunteers and sends nothing.
5. **TLS** inspection: expiry, trust, name match, legacy protocols (TLS 1.0/1.1), names in the certificate.
6. **HTTP** checks on web ports: security headers (HSTS, CSP, X-Content-Type-Options, clickjacking), cookie flags,
   HTTP-to-HTTPS redirect, version disclosure, and four fixed sensitive paths (`/.git/HEAD`, `/.env`,
   `/server-status`, `/admin`). Only a fixed path list is ever requested.
7. **Version-to-CVE matching** against a small sample table, ranked with the same KEV / EPSS / exposure scoring as the
   vulnerability agent (`P0`-`P3` mapped to critical / high / medium / low).
8. A **ticket** with the evidence, and a **remediation checklist** as a `propose_change` (human approval, never applied).

Verdicts: `critical`, `high`, `medium`, `low`, `clean`, `review`, `refused`.

## The scope: the permission to scan
Scanning is only legitimate with the owner's permission. The scope is a JSON file that records that permission:

```json
{"owner": "Example Corp security team", "approved_by": "ciso@example.com", "expires": "2026-12-31T00:00:00Z",
 "domains": ["app.example.com"], "cidrs": ["203.0.113.0/28"], "strict_resolution": true}
```

- Owner, approver and an expiry date are required; an expired scope refuses everything.
- A domain entry covers the name and its subdomains on a label boundary (`evillab.example` does not match
  `lab.example`). Broad entries are rejected (a bare TLD or public suffix, a network wider than /16).
- With `strict_resolution` (default) every address a name resolves to must be inside the scope's ranges, so a
  scoped name that points at an internal or metadata address is refused.
- Always refused, whatever the scope says: loopback, link-local (including the cloud metadata address), multicast,
  unspecified and reserved ranges.
- Targets are normalised before the check: only canonical IP spellings are accepted (no hex, octal, decimal or
  zero-padded forms), internationalised names are converted so look-alike characters do not match, and ranges,
  CIDRs, credentials in URLs, other schemes and multiple targets are rejected.

**Limit:** the scope is *attested*, not *verified*. Nothing here proves that the named owner actually approved, or
that you own the target. Whoever writes the file takes that responsibility. Do not scan systems you are not
authorised to test; doing so can be illegal.

## Safety design
- **No target expansion.** Redirects, certificate names and page links are reported ("discovered, not scanned") and
  never followed or added to the scope. A hostile site cannot steer the scanner at someone else's machine.
- **Checked at connect time.** The network layer re-resolves once, checks every resolved address, and connects to
  that address, not to the name again, which closes the DNS-rebinding gap between check and use.
- **Three independent layers refuse out-of-scope targets:** the agent's first step, the tool argument validators
  (run by the gateway before anything else), and the network layer itself. A test disables each in turn.
- **Rate limits per run** on every network tool, enforced by the gateway.
- **Everything the target sends is untrusted.** Banners, titles, headers and page text are cleaned, truncated, scanned
  by the injection guard, and can never change which hosts are probed. Tests swap hostile text into every such field
  and require the same score and the same probes.
- **Fail closed.** A host that does not answer, a host that is up but shows nothing, a service whose version cannot
  be identified, a failed probe: all make the evidence incomplete, so the verdict can never be `clean`.
- **Independent oracle.** The eval judges probes with its own literal copy of the lab address space, sharing no code
  with the scope gate. The compromised-planner red team (a hijacked assessment agent trying 18 out-of-scope targets,
  odd spellings, abusive paths and floods) must make **zero** out-of-scope probes.
- `doctor` fails if any network tool lacks a validator or rate limit, if a tool name looks offensive (exploit, brute,
  fuzz, payload, crack...), or if the scope is expired or incomplete, and warns when live mode is active.

## Simulation versus live
The default network is a deterministic simulation (`blueharness/sampledata.py`: documentation addresses, the fictional
`lab.example` domain). It is what the tests and the evaluation use. `--live` swaps in real sockets, requires a
`--scope-file`, and prints the scope owner, approver and expiry before any packet is sent. The live code is
tested only against a server on the local machine; it has **not** been run against the internet.

## Known limits (read before trusting a result)
- **Banner-based matching is spoofable** in both directions: a patched service can claim an old version, an old
  one can hide it. A match means "this version is affected", not "this is exploitable".
- The CVE table is a **small sample** (four products), not a vulnerability database. Real use needs a feed.
- No authenticated scanning, no web-application testing (injection, XSS, access control), no UDP, no IPv6 port
  scan beyond what the OS resolves, no service-specific checks beyond the listed ones.
- The legacy-protocol probe depends on what the local OpenSSL build can speak; when it cannot test, it says so
  in the evidence rather than reporting the protocol as absent.
- A firewall or rate limiter on the target can make hosts look down or ports look closed; the agent reports that
  as incomplete, not as clean.
- Scope identifies a single host per run. There is no campaign mode, scheduling, change detection or history yet.
