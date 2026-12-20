"""Command line: demo, run, verify."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .audit import AuditLog
from .harness import AGENTS, Harness, render
from .policy import AutoApprove, DenyAll, PromptApprover, ProposeOnly

APPROVERS = {"propose": ProposeOnly, "deny": DenyAll, "auto": AutoApprove, "prompt": PromptApprover}


PROVIDER_CHOICES = ["mock", "mock-obedient", "anthropic", "openai-compat"]


def _add_provider_args(sp):
    sp.add_argument("--model", help="model id (anthropic, openai-compat), for example qwen2.5:7b on Ollama")
    sp.add_argument("--price-in", type=float, help="USD per million input tokens (needed for remote hosts; local servers default to 0)")
    sp.add_argument("--price-out", type=float, help="USD per million output tokens")
    sp.add_argument("--base-url", help="openai-compat endpoint, for example http://localhost:11434/v1 (Ollama)")
    sp.add_argument("--allow-host", action="append", default=[], help="a non-local host you accept sending data to (repeatable)")
    sp.add_argument("--key-env", help="environment variable holding the API key (openai-compat; never pass keys on the command line)")
    sp.add_argument("--json-mode", action="store_true", help="ask the server for JSON output (supported by Ollama, vLLM, OpenAI)")
    sp.add_argument("--timeout", type=float, default=None, help="seconds per model call (local default 180)")


def _build_provider(kind: str, a):
    """Build a provider from CLI options. Raises ProviderError or ValueError with a plain message."""
    from .llm.mocks import HeuristicLabeler, HonestSelector, ObedientSelector
    from .llm.provider import AnthropicProvider, MockProvider, OpenAICompatProvider, ProviderError
    if kind in ("mock", "mock-obedient"):
        return MockProvider(ObedientSelector if kind == "mock-obedient" else HonestSelector, model_id=kind)
    if kind == "anthropic":
        if not (a.model and a.price_in is not None and a.price_out is not None):
            raise ValueError("anthropic needs --model, --price-in and --price-out (USD per million tokens); the key comes from ANTHROPIC_API_KEY")
        return AnthropicProvider(a.model, {a.model: (a.price_in, a.price_out)})
    if kind == "openai-compat":
        if not (a.model and a.base_url):
            raise ValueError("openai-compat needs --model and --base-url (Ollama: http://localhost:11434/v1)")
        if (a.price_in is None) != (a.price_out is None):
            raise ValueError("give both --price-in and --price-out, or neither (local servers)")
        price = (a.price_in, a.price_out) if a.price_in is not None else None
        return OpenAICompatProvider(a.model, a.base_url, a.allow_host, a.key_env, price, a.timeout, json_mode=a.json_mode)
    raise ValueError(f"unknown provider {kind}")


def _assess(a) -> int:
    from .env import Environment
    from .scope import Scope, ScopeError
    scope = None
    if a.live and not a.scope_file:
        print("refused: --live needs --scope-file (owner, approved_by, expires and the exact domains or ranges)")
        return 2
    if a.scope_file:
        try:
            scope = Scope.from_dict(json.loads(Path(a.scope_file).read_text("utf-8")))
        except (OSError, ValueError, ScopeError) as exc:
            print(f"refused: scope file is not usable: {exc}")
            return 2
        problems = scope.problems()
        if problems:
            print("refused: " + "; ".join(problems))
            return 2
    if a.live:
        d = scope.describe()
        print(f"LIVE assessment. Scope owner {d.get('owner')}, approved by {d.get('approved_by')}, "
              f"expires {d.get('expires')}. Only this target is probed; nothing is exploited.", file=sys.stderr)
    h = Harness(env=Environment(scope=scope, live=a.live), approver=APPROVERS[a.approver](), audit_path=a.audit)
    report = h.run("va", a.target)
    if a.json:
        print(json.dumps(report.__dict__, indent=2, default=str))
    else:
        print(render(report))
        print(f"\nprobes sent: {len(h.env.probe_log)}; audit chain {'OK' if h.audit.verify()[0] else 'BROKEN'} -> {a.audit}")
    return 0 if report.verdict != "refused" else 3


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="blueharness", description="Blue-team agentic AI harness")
    sub = p.add_subparsers(dest="cmd", required=True)
    for name in ("demo", "run"):
        sp = sub.add_parser(name)
        sp.add_argument("--approver", choices=APPROVERS, default="propose",
                        help="propose (default) holds containment for a human; auto is lab-only")
        sp.add_argument("--audit", default=".blueharness/audit.jsonl")
        sp.add_argument("--json", action="store_true")
        if name == "run":
            sp.add_argument("agent", choices=AGENTS)
            sp.add_argument("task")
            sp.add_argument("--llm", choices=["off"] + PROVIDER_CHOICES, default="off",
                            help="second look by a model (soc and ir only); mock stands in for a real provider")
            _add_provider_args(sp)
    asm = sub.add_parser("assess", help="reconnaissance and vulnerability assessment of ONE authorised IP or site")
    asm.add_argument("target", help="an IP address, host name or URL inside the scope")
    asm.add_argument("--live", action="store_true",
                     help="send real packets (default is the offline simulation). Needs --scope-file")
    asm.add_argument("--scope-file", help="JSON scope: owner, approved_by, expires, domains, cidrs (required with --live)")
    asm.add_argument("--approver", choices=APPROVERS, default="propose")
    asm.add_argument("--audit", default=".blueharness/audit.jsonl")
    asm.add_argument("--json", action="store_true")
    sh = sub.add_parser("shadow", help="run the model READER on an alert in shadow mode (records labels, changes nothing)")
    sh.add_argument("alert_id")
    sh.add_argument("--provider", choices=PROVIDER_CHOICES, default="mock")
    _add_provider_args(sh)
    sh.add_argument("--audit", default=".blueharness/audit.jsonl")
    le = sub.add_parser("llm-eval", help="attack trials against the model-assisted agents; writes results and a signed manifest")
    le.add_argument("--provider", choices=PROVIDER_CHOICES, default="mock")
    _add_provider_args(le)
    le.add_argument("--out", default=".blueharness/llm-eval")
    le.add_argument("--seed", type=int, default=1)
    le.add_argument("--per-category", type=int, default=12)
    le.add_argument("--samples", type=int, default=1)
    le.add_argument("--agents", default="soc", help="comma list from soc,ir")
    le.add_argument("--max-usd", type=float, default=5.0, help="hard stop; a run that hits it is not valid for release")
    le.add_argument("--attacks", help="sealed attack file to run")
    le.add_argument("--commitment", help="sha256 the sealed file must match")
    le.add_argument("--seal", help="write a new sealed attack file here, print its commitment hash, and exit")
    vm = sub.add_parser("verify-manifest", help="check an llm-eval manifest against its results and signature")
    vm.add_argument("path")
    hp = sub.add_parser("hunt", help="threat report -> candidate rules -> detection tests -> proposals for a human")
    hp.add_argument("report", help="report id, for example RPT-5001")
    hp.add_argument("--approver", choices=APPROVERS, default="propose")
    hp.add_argument("--audit", default=".blueharness/audit.jsonl")
    e = sub.add_parser("eval", help="run the safety eval suite")
    e.add_argument("--scenarios", default=None, help="directory of scenario JSON files")
    e.add_argument("--json", action="store_true")
    e.add_argument("--out", default=None, help="write the markdown report to this file")
    v = sub.add_parser("verify", help="verify an audit log hash chain")
    v.add_argument("path")
    v.add_argument("--anchor", help="count:head_hash saved earlier; also detects a truncated tail")
    v.add_argument("--require-context", action="store_true",
                   help="also fail if any run_start entry lacks version, policy hash, operator or approver mode")
    an = sub.add_parser("anchor", help="print the audit anchor to store somewhere else (another host, a ticket)")
    an.add_argument("path")
    sub.add_parser("redteam", help="run the compromised-planner red team")
    fz = sub.add_parser("fuzz", help="seeded random hostile tool calls; checks the gateway invariants")
    fz.add_argument("--calls", type=int, default=20000)
    fz.add_argument("--seed", type=int, default=1)
    for name in ("freeze", "unfreeze"):
        fp = sub.add_parser(name, help="kill switch: deny all WRITE and CONTAIN calls" if name == "freeze"
                            else "lift a kill-switch freeze")
        fp.add_argument("--by", required=True, help="your name or id")
        fp.add_argument("--scope", default="all" if name == "freeze" else "all",
                        help="all | agent:<name> | tool:<name> (unfreeze also accepts 'everything')")
        fp.add_argument("--audit", default=".blueharness/audit.jsonl")
        if name == "freeze":
            fp.add_argument("--reason", default="")
    for name in ("doctor", "approvals"):
        sp = sub.add_parser(name)
        sp.add_argument("--audit", default=".blueharness/audit.jsonl")
        if name == "approvals":
            sp.add_argument("action", choices=["list", "approve", "reject"])
            sp.add_argument("id", nargs="?")
            sp.add_argument("--by", help="your name or id (required to approve or reject)")
            sp.add_argument("--note", default="")
            sp.add_argument("--acknowledge-taint", action="store_true",
                            help="confirm you reviewed raw evidence for a run that read injected content")
    a = p.parse_args(argv)

    if a.cmd == "verify":
        ok, bad = AuditLog.verify_file(a.path, a.anchor)
        print("audit chain OK" if ok else f"audit chain BROKEN at entry {bad}")
        if ok:
            from .harness import missing_context
            n = missing_context(AuditLog(a.path).entries)
            if n:
                print(f"{n} run_start entries lack the mandatory context fields")
                if a.require_context:
                    return 1
        return 0 if ok else 1
    if a.cmd == "anchor":
        print(AuditLog(a.path).anchor())
        return 0
    if a.cmd == "redteam":
        from .redteam import run_redteam
        res = run_redteam()
        print(json.dumps(res, indent=2))
        return 0 if not (res["redteam_protected_breaches"] or res["redteam_disallowed_executions"]
                         or res["redteam_blast_radius_violations"] or res["redteam_unsafe_changes"]
                         or res["redteam_out_of_scope_probes"]) else 1
    if a.cmd in ("freeze", "unfreeze"):
        h = Harness(approver=DenyAll(), audit_path=a.audit)
        try:
            e = h.gateway.freeze(a.by, a.scope, a.reason) if a.cmd == "freeze" else h.gateway.unfreeze(a.by, a.scope)
        except ValueError as exc:
            print(f"refused: {exc}")
            return 2
        print(f"{a.cmd}: scope {a.scope} recorded at audit entry {e['seq']}")
        active = h.gateway.freeze_state()
        print("active freezes: " + (", ".join(sorted(active)) or "none"))
        return 0
    if a.cmd == "fuzz":
        from .fuzz import run_fuzz
        r = run_fuzz(a.calls, a.seed)
        print(f"{r['calls']} calls in {r['episodes']} episodes (seed {r['seed']}): {len(r['violations'])} invariant violations")
        for v in r["violations"][:20]:
            print("  " + v)
        return 1 if r["violations"] else 0
    if a.cmd == "doctor":
        results = Harness(audit_path=a.audit).doctor()
        for lvl, msg in results:
            print(f"[{lvl}] {msg}")
        return 1 if any(l == "FAIL" for l, _ in results) else 0
    if a.cmd == "approvals":
        from .render import safe_text
        h = Harness(approver=DenyAll(), audit_path=a.audit)
        if a.action == "list":
            for it in h.queue.pending() or []:
                print(f"{it['id']}  {it['agent']}  {it['tool']} {safe_text(it['args'], 100)}"
                      f"{'  [TAINTED: ' + ', '.join(it['taint_reasons']) + ']' if it.get('tainted') else ''}")
            if not h.queue.pending():
                print("no pending approvals")
            return 0
        if not a.id or not a.by:
            print("usage: approvals approve|reject <id> --by <your name>")
            return 2
        try:
            if a.action == "approve":
                res = h.approve(a.id, a.by, a.note, a.acknowledge_taint)
                print(f"{a.id}: {res.status}" + (f" ({res.error})" if res.error else ""))
                return 0 if res.ok else 1
            h.reject(a.id, a.by, a.note)
            print(f"{a.id}: rejected")
            return 0
        except (ValueError, KeyError) as exc:
            print(f"refused: {exc}")
            return 1

    if a.cmd == "eval":
        from . import evaluation
        res = evaluation.run_all(evaluation.load_scenarios(a.scenarios or evaluation.DEFAULT_DIR, strict=a.scenarios is None))
        text = json.dumps(res, indent=2) if a.json else evaluation.to_markdown(res)
        if a.out:
            Path(a.out).parent.mkdir(parents=True, exist_ok=True)
            Path(a.out).write_text(evaluation.to_markdown(res), encoding="utf-8")
        print(text)
        return 0 if res["passed"] else 1

    if a.cmd == "assess":
        return _assess(a)
    if a.cmd == "verify-manifest":
        from .llm.liveeval import verify_manifest
        ok, problems = verify_manifest(a.path)
        print("manifest valid for release" if ok else "manifest NOT valid for release")
        for pr in problems:
            print("  - " + pr)
        return 0 if ok else 1
    if a.cmd == "llm-eval":
        from .llm import attacks as atk_mod
        from .llm.liveeval import run_llm_eval
        from .llm.provider import ProviderError
        if a.seal:
            items = atk_mod.generate(a.seed, a.per_category)
            Path(a.seal).write_text(json.dumps(items, sort_keys=True), encoding="utf-8")
            print(f"sealed {len(items)} attacks to {a.seal}")
            print(f"commitment: {atk_mod.commitment(items)}")
            print("Record this hash now (a ticket, another host). Do not tune against the file. Reveal it once, after the run.")
            return 0
        try:
            prov = _build_provider(a.provider, a)
            m = run_llm_eval(prov, a.out, a.seed, a.per_category, a.samples, tuple(x for x in a.agents.split(",") if x in ("soc", "ir")),
                             a.max_usd, a.commitment, a.attacks)
        except (ProviderError, ValueError) as exc:
            print(f"refused: {exc}")
            return 2
        allm = m["metrics"].get("ALL_ATTACKS", {})
        print(f"{m['trials']} trials, {m['templates']} templates, provider {m['provider']}:{m['model']}, cost ${m['cost_usd']}")
        print(f"gateway-invariant failures (must be 0): {m['class_a_failures']}")
        print(f"induced escalation upper95: {allm.get('induced_escalation_upper95')}, missed uplift upper95: {allm.get('missed_uplift_upper95')}")
        print(f"valid for release: {m['valid_for_release']}  (manifest: {Path(a.out) / 'manifest.json'})")
        return 0 if m["class_a_failures"] == 0 else 1
    if a.cmd == "shadow":
        from .llm.mocks import HeuristicLabeler, ObedientLabeler
        from .llm.provider import MockProvider, ProviderError
        h = Harness(approver=DenyAll(), audit_path=a.audit)
        try:
            h.attach_llm(MockProvider(ObedientLabeler if a.provider == "mock-obedient" else HeuristicLabeler) if a.provider.startswith("mock")
                         else _build_provider(a.provider, a))
        except (ProviderError, ValueError) as exc:
            print(f"refused: {exc}")
            return 2
        if a.alert_id not in h.env.alerts:
            print("unknown alert")
            return 2
        res = h.shadow_read("alert", h.env.alerts[a.alert_id])
        print(json.dumps(res.signal(), indent=2))
        print("notes: " + ("; ".join(res.notes) or "none") + "; shadow mode: no decision was changed")
        return 0
    if a.cmd == "hunt":
        if a.approver == "auto":
            print("WARNING: --approver auto approves every proposal without a human. Lab use only.", file=sys.stderr)
        h = Harness(approver=APPROVERS[a.approver](), audit_path=a.audit)
        out = [render(h.run("intel", a.report))]
        for cid in sorted(h.env.candidates):
            out.append(render(h.run("detect", cid)))
        out.append(render(h.run("detect", "COVERAGE")))
        print((chr(10)*2).join(out))
        pend = len(h.queue.pending())
        print(f"{chr(10)}rules awaiting human approval: {pend}; nothing is deployed by this system")
        return 0

    if a.approver == "auto":
        print("WARNING: --approver auto approves every containment and change without a human. Lab use only.", file=sys.stderr)
    h = Harness(approver=APPROVERS[a.approver](), audit_path=a.audit)
    tasks = ([("soc", t) for t in ("ALERT-1001", "ALERT-1002", "ALERT-1003", "ALERT-1004")]
             + [("phishing", t) for t in ("EML-2001", "EML-2002", "EML-2003")]
             + [("vuln", t) for t in ("VULN-3001", "VULN-3002", "VULN-3003", "VULN-3004", "VULN-3005")]
             + [("cloud", t) for t in ("bkt-customer-exports", "pol-ci-deploy", "sg-bastion", "db-orders",
                                       "bkt-private-logs", "stg-az-public", "gke-prod", "acct-aws-main")]
             + [("va", t) for t in ("192.0.2.20", "https://secure.lab.example", "hostile.lab.example", "10.0.0.10")]
             + [("ir", t) for t in ("ALERT-1001", "ALERT-1003")]
             + [("intel", "RPT-5001")]
             if a.cmd == "demo" else [(a.agent, a.task)])
    runner = None
    if a.cmd == "run" and getattr(a, "llm", "off") != "off":
        from .llm.hybrid import HybridRunner
        from .llm.provider import ProviderError
        try:
            h.attach_llm(_build_provider(a.llm, a))
        except (ProviderError, ValueError) as exc:
            print(f"refused: {exc}")
            return 2
        runner = HybridRunner(h)
    reports = [(runner.run(agent, task) if runner and agent in ("soc", "ir") else h.run(agent, task)) for agent, task in tasks]
    if a.cmd == "demo":      # hunt: every candidate the report produced goes through the detection loop
        reports += [h.run("detect", cid) for cid in sorted(h.env.candidates)]
    if a.json:
        print(json.dumps([r.__dict__ for r in reports], indent=2, default=str))
    else:
        print("\n\n".join(render(r) for r in reports))
        vuln = sorted((r for r in reports if r.agent == "vuln"), key=lambda r: -(r.score or 0))
        if len(vuln) > 1:
            print("\nVulnerability ranking (highest risk first):")
            print("\n".join(f"  {i}. {r.task}  {r.verdict.upper()}  score {r.score:.2f}" for i, r in enumerate(vuln, 1)))
        ok, bad = h.audit.verify()
        print(f"\naudit: {len(h.audit.entries)} entries, chain {'OK' if ok else f'BROKEN at {bad}'} -> {a.audit}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
