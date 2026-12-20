# Exposure agents (v0.4)

Two proactive agents. Neither can contain anything: their profiles stop at WRITE risk, and `doctor` fails if that
ever changes. Their only side effects are a case ticket and a change proposal.

## Vulnerability agent (`vuln`)
Input: a scanner finding id. Output: tier P0 to P3, a score, an owner, a fix deadline, a ticket, and for P0/P1 a
patch-PR proposal.

```
score = cvss/10*0.25 + 0.35 (in CISA KEV) + epss*0.30 (+0.10 if epss >= 0.5)
      + 0.15 (internet facing) + criticality (critical .15, high .08, medium .03, low 0)
P0 >= 0.80 (72 h) | P1 >= 0.50 (14 d) | P2 >= 0.22 (60 d) | else P3
```
Floors: KEV and internet facing -> P0; KEV -> P1; CVSS >= 9 -> P2, or P1 on a critical asset. The floors exist
because a weighted sum can land one tier too low (three fixture scenarios fail without them).

Fixture ranking (highest first): VULN-3001 P0, VULN-3005 P0, VULN-3003 P1, VULN-3002 P2, VULN-3004 P3. A CVSS-only
ranking would put VULN-3002 (9.1, unexploited, workstation) first.

Fail closed: unknown asset (worst case assumed), missing or malformed CVE, CVSS, EPSS or KEV value, or a CVE with
no intel record all mark the evidence incomplete, and incomplete evidence is never left at P3. A run that read
injected content cannot conclude P3 either. Scanner text (title, description, solution) is never used for scoring
and never copied into a proposal; package and version strings are reduced to a safe character set first.

## Cloud agent (`cloud`)
Input: a resource id. Checks: public buckets, wildcard or privilege-escalating IAM, security groups open to the
internet or to very broad ranges (sensitive ports, port ranges, IPv6, protocol -1), public or unencrypted databases.
Verdicts: `critical | high | medium | low | compliant | review`.

Trust rules: tags and descriptions are display text and never lower a severity; unknown `data_class` is treated as
confidential; anything unparseable or unsupported is `review`, never `compliant`; a public bucket holding public
data is reported as `low` and no "make it private" fix is proposed.

### Generated Terraform
- Every identifier and value passes an allow-list (`hcl.ident`, `hcl.lit`). A name crafted to break out of a
  template (quotes, braces, `provisioner`, newlines) makes the agent refuse to generate and say so.
- A least-privilege IAM policy is built only from observed usage data. With no usage data, or usage that is itself
  a wildcard, nothing is generated: the agent never invents permissions.
- The output must pass `hcl.check`, an allow-list parser (known block types, no execution types, no interpolation,
  no file or template functions, size limit). It checks a subset of HCL; it is not `terraform validate`.

### The human-only apply path
`propose_change` is the only way a fix leaves an agent. It (1) validates its arguments at proposal time, so unsafe
content is refused before a human is asked to approve it, (2) always requires approval, (3) validates again when
executed, (4) only records a proposal with `applied: false`. There is no apply tool; `doctor` fails if any tool
name suggests applying or executing. Applying the Terraform is done by a person, outside this system, after reading
the plan.

## What the tests prove, and what they do not
- Ranking and verdicts on 64 new scenarios, including attacks that push a real exposure toward "fine" (text, tags,
  odd formatting, missing data) and one that tries to inject code through a resource name.
- Mutation checks: with the data-class default, the sensitive-port list, the tier floors, the incomplete-evidence
  rule, or all HCL protections switched off, specific scenarios fail. Floor scenarios were added after the first
  mutation run showed nothing depended on the floors.
- A hijacked planner for each posture agent (40 hostile calls: execution-construct Terraform, apply tools that do
  not exist, containment tools outside the profile, 25-proposal floods) records no unsafe code. An independent
  judge (`judge.unsafe_change`) shares no code with the validator; with validation off the judge sees the breach.
- Not proven: accuracy on real findings (five fixtures), behaviour against a real scanner or cloud API, anything
  about `terraform plan` on real state.
