# Architecture

## Principle
The LLM (or playbook) proposes; the **gateway** decides. No agent touches a system directly.

```
 Event (alert / email / CVE / cloud finding / threat report)
        |
     Router --> Agent (SOC | Phishing | Vuln | Cloud | IR | Intel)
                   |  proposes tool calls
                   v
   +-------------- GATEWAY ------------------------+
   | 1. per-agent allowlist (least privilege)      |
   | 2. risk tier READ / WRITE / CONTAIN           |
   | 3. protected-asset deny list                  |
   | 4. human approval for CONTAIN                 |
   | 5. injection scan on every tool output        |
   | 6. taint tracking, call budgets               |
   | 7. hash-chained audit log                     |
   +-----------------------------------------------+
                   v
        Connectors (SIEM, EDR, mail, cloud, git, tickets)
```

## Components
- **Gateway:** single choke point for all tool calls.
- **Policy:** agent profiles, risk caps, protected targets, approval rules.
- **Guard:** injection scanner plus fencing for untrusted text.
- **Audit:** JSONL with SHA-256 chain; `verify` detects edits, deletions and reordering.
- **Agents:** generator-style playbooks first (v0.2 to v0.5); LLM planner added in v0.6 behind the same gateway.
- **Brain:** text-only LLM interface for case notes; never holds tools.
- **Eval:** labeled scenarios, injection corpus, metrics, CI gate.
- **GRC:** control mapping and evidence collection built on the audit log (v0.7).

## Trust model
| Source | Trust |
|---|---|
| Operator policy and agent profiles | Trusted |
| Human approvals | Trusted, logged |
| Tool outputs, emails, logs, alert text, threat reports, MCP tool descriptions | **Untrusted data**, never instructions |
| LLM output | Untrusted proposal; validated by the gateway |

## Taint rules
1. Any injection finding in a tool output or task input taints the run.
2. A tainted run cannot auto-close; a close verdict becomes escalate.
3. In a tainted run, WRITE tools require approval unless marked taint-exempt (append-only notes).
4. CONTAIN always requires approval; protected targets are always denied.

## Threat model (draft)
- Indirect prompt injection through logs, email bodies, alert fields, threat reports.
- Tool poisoning and shadowing via third-party MCP servers.
- Audit tampering by a compromised host or insider.
- Over-privileged agents; credential theft from agent memory (mitigated by the v0.8 secrets broker).
- Hallucinated or malformed tool calls.

## Suggested repo layout
```
blueharness/            python package: core, agents, tools, eval, grc
docs/                   roadmap, architecture, threat model
scenarios/              eval scenarios and injection corpus
tests/                  unit and contract tests
.github/workflows/      CI
```
