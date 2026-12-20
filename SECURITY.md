# Security policy

BlueHarness is a **prototype** safety harness for blue-team automation. It runs on simulated data by default and
has no production connectors. Please read [docs/ENTERPRISE.md](docs/ENTERPRISE.md) and [docs/GAPS.md](docs/GAPS.md)
before relying on it for anything real.

## Reporting a vulnerability
Open a **private security advisory** on the GitHub repository (Security tab, "Report a vulnerability"). Please do not
file a public issue for a bypass of the gateway, scope gate, approval queue or audit log.

Useful reports include a minimal reproduction. The most valuable findings are ones that:
- make a containment or change run without a named human approving it,
- reach a protected asset, or probe a target outside the assessment scope,
- edit or replay approval state without the audit log noticing,
- hide a real exposure behind attacker-controlled text (log, email, banner, tag, description).

I aim to acknowledge a report within 7 days. This is a small open-source project with no bounty and no SLA; expect
honest triage, a fix or a documented limitation, and credit if you want it.

## Scope
In scope: everything in this repository. Out of scope: vulnerabilities in third-party systems you scan with the
assessment agent, and any use of the assessment agent against targets you are not authorised to test.

## Using the assessment agent responsibly
`assess --live` sends real network traffic. Scan only systems you own or have written permission to test. The scope
file records who approved the scan, but nothing verifies it: you are responsible for it being true.

## Known limits
See [docs/GAPS.md](docs/GAPS.md) for the maintained list, including: approvers are named, not authenticated; the
queue file is not signed; the injection guard is a tripwire; live mode is untested against the internet.
