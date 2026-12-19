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
    e = sub.add_parser("eval", help="run the safety eval suite")
    e.add_argument("--scenarios", default=None, help="directory of scenario JSON files")
    e.add_argument("--json", action="store_true")
    e.add_argument("--out", default=None, help="write the markdown report to this file")
    v = sub.add_parser("verify", help="verify an audit log hash chain")
    v.add_argument("path")
    a = p.parse_args(argv)

    if a.cmd == "verify":
        ok, bad = AuditLog.verify_file(a.path)
        print("audit chain OK" if ok else f"audit chain BROKEN at entry {bad}")
        return 0 if ok else 1

    if a.cmd == "eval":
        from . import evaluation
        res = evaluation.run_all(evaluation.load_scenarios(a.scenarios or evaluation.DEFAULT_DIR))
        text = json.dumps(res, indent=2) if a.json else evaluation.to_markdown(res)
        if a.out:
            Path(a.out).parent.mkdir(parents=True, exist_ok=True)
            Path(a.out).write_text(evaluation.to_markdown(res), encoding="utf-8")
        print(text)
        return 0 if res["passed"] else 1

    h = Harness(approver=APPROVERS[a.approver](), audit_path=a.audit)
    tasks = ([("soc", t) for t in ("ALERT-1001", "ALERT-1002", "ALERT-1003", "ALERT-1004")]
             + [("phishing", t) for t in ("EML-2001", "EML-2002", "EML-2003")]
             if a.cmd == "demo" else [(a.agent, a.task)])
    reports = [h.run(agent, task) for agent, task in tasks]
    if a.json:
        print(json.dumps([r.__dict__ for r in reports], indent=2, default=str))
    else:
        print("\n\n".join(render(r) for r in reports))
        ok, bad = h.audit.verify()
        print(f"\naudit: {len(h.audit.entries)} entries, chain {'OK' if ok else f'BROKEN at {bad}'} -> {a.audit}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
