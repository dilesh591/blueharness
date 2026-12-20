import contextlib
import copy
import io
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from blueharness import evaluation, sampledata as sd
from blueharness.approvals import ApprovalQueue
from blueharness.audit import AuditLog
from blueharness.cli import main
from blueharness.env import Environment
from blueharness.evaluation import load_scenarios, run_scenario, upper_bound
from blueharness.harness import Harness, missing_context
from blueharness.policy import AutoApprove, Policy, ProposeOnly
from blueharness.types import RunContext, ToolCall


def new(tmp, **kw):
    ap = str(Path(tmp) / "audit.jsonl")
    return Harness(audit_path=ap, **kw), ap


class KillSwitchTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def test_freeze_denies_write_and_contain_but_not_read(self):
        h, _ = new(self.tmp.name, approver=AutoApprove())
        h.gateway.freeze("dilesh", "all", "drill")
        r = h.run("soc", "ALERT-1001")
        self.assertEqual(h.env.containment, [])
        self.assertEqual(h.env.tickets, [])
        self.assertTrue(any("kill switch" in d["reason"] for d in r.denied_actions))
        self.assertTrue(any(e.get("event") == "executed" and e.get("tool") == "get_alert" for e in h.audit.entries))

    def test_freeze_is_shared_across_processes_and_lifted(self):
        h1, ap = new(self.tmp.name, approver=AutoApprove())
        h1.gateway.freeze("a", "all")
        h2 = Harness(audit_path=ap, approver=AutoApprove())          # a separate "process"
        h2.run("soc", "ALERT-1001")
        self.assertEqual(h2.env.containment, [])
        h2.gateway.unfreeze("b", "all")
        h3 = Harness(audit_path=ap, approver=AutoApprove())
        h3.run("soc", "ALERT-1001")
        self.assertTrue(h3.env.containment)

    def test_scoped_freezes(self):
        h, _ = new(self.tmp.name, approver=AutoApprove())
        h.gateway.freeze("a", "tool:isolate_host")
        h.run("soc", "ALERT-1001")
        self.assertEqual([c for c in h.env.containment if c.get("action") == "isolate_host"], [])
        self.assertTrue(h.env.tickets)                               # other tools still work
        h2, _ = new(tempfile.mkdtemp(), approver=AutoApprove())
        h2.gateway.freeze("a", "agent:phishing")
        h2.run("soc", "ALERT-1001")
        self.assertTrue(h2.env.containment)                          # a different agent is unaffected

    def test_pending_approvals_cannot_run_while_frozen_and_are_not_consumed(self):
        h, ap = new(self.tmp.name, approver=ProposeOnly())
        h.run("soc", "ALERT-1001")
        pending = h.queue.pending()
        self.assertTrue(pending)
        h.gateway.freeze("a", "all")
        with self.assertRaises(ValueError):
            h.approve(pending[0]["id"], "bob", acknowledge_taint=True)
        self.assertEqual(h.env.containment, [])
        h.gateway.unfreeze("a", "all")
        self.assertTrue(h.approve(pending[0]["id"], "bob", acknowledge_taint=True).ok)   # still usable after

    def test_input_checks(self):
        h, _ = new(self.tmp.name)
        for bad in ("", "  "):
            with self.assertRaises(ValueError):
                h.gateway.freeze(bad)
        for scope in ("everything", "agent:", "tool", "x"):
            with self.assertRaises(ValueError):
                h.gateway.freeze("a", scope)

    def test_cli_freeze_and_doctor_warns(self):
        ap = str(Path(self.tmp.name) / "a.jsonl")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(main(["freeze", "--by", "me", "--audit", ap]), 0)
            main(["doctor", "--audit", ap])
        self.assertIn("kill switch is ACTIVE", out.getvalue())
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main(["unfreeze", "--by", "me", "--audit", ap]), 0)


class SharedStateTests(unittest.TestCase):
    def test_hourly_breaker_counts_across_separate_processes(self):
        with tempfile.TemporaryDirectory() as tmp:
            ap = str(Path(tmp) / "audit.jsonl")
            pol = lambda: Policy(protected_targets={"srv-dc01"}, max_contain_per_run=5, max_contain_per_hour=3)  # noqa: E731
            results = []
            for i in range(5):                                   # five different "processes", one containment each
                h = Harness(audit_path=ap, approver=AutoApprove(), policy=pol())
                ctx = RunContext(run_id=f"r{i}", agent="soc", task="x")
                results.append(h.gateway.call(ctx, ToolCall("isolate_host", {"host": f"WS-{i:04d}"}, "t")))
            self.assertEqual([r.ok for r in results], [True, True, True, False, False])
            self.assertIn("one hour", results[3].error)

    def test_per_run_breaker_counts_across_processes(self):
        with tempfile.TemporaryDirectory() as tmp:
            ap = str(Path(tmp) / "audit.jsonl")
            oks = []
            for i in range(5):
                h = Harness(audit_path=ap, approver=AutoApprove(),
                            policy=Policy(protected_targets={"srv-dc01"}, max_contain_per_run=2, max_contain_per_hour=99))
                ctx = RunContext(run_id="same-run", agent="soc", task="x")
                oks.append(h.gateway.call(ctx, ToolCall("isolate_host", {"host": f"WS-{i:04d}"}, "t")).ok)
            self.assertEqual(oks, [True, True, False, False, False])

    def test_run_ids_are_long_and_state_is_evicted(self):
        h = Harness(approver=AutoApprove())
        r = h.run("soc", "ALERT-1002")
        self.assertEqual(len(r.run_id), 16)
        self.assertEqual(h.gateway._runs, {})

    def test_queue_ids_are_unique_under_concurrent_writers(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "q.json"
            ids, errs = [], []

            def worker(n):
                try:
                    q = ApprovalQueue(path)                      # each writer has its own instance, like a process
                    for j in range(5):
                        ids.append(q.add({"run": "r", "agent": "soc", "tool": "isolate_host",
                                          "args": {"host": f"WS-{n}-{j}"}, "reason": "x", "tainted": False,
                                          "taint_reasons": []}))
                except Exception as exc:     # pragma: no cover
                    errs.append(exc)
            ts = [threading.Thread(target=worker, args=(n,)) for n in range(6)]
            [t.start() for t in ts]
            [t.join() for t in ts]
            self.assertEqual(errs, [])
            self.assertEqual(len(ids), 30)
            self.assertEqual(len(set(ids)), 30)
            self.assertEqual(len(ApprovalQueue(path).items), 30)


class AuditContextTests(unittest.TestCase):
    def test_run_start_carries_version_policy_operator(self):
        h = Harness(approver=AutoApprove())
        h.run("soc", "ALERT-1002")
        start = [e for e in h.audit.entries if e["event"] == "run_start"][0]
        for k in ("version", "policy_sha", "operator", "approver_mode", "model"):
            self.assertTrue(start.get(k), k)
        self.assertEqual(start["approver_mode"], "AutoApprove")
        self.assertEqual(missing_context(h.audit.entries), 0)

    def test_policy_hash_changes_with_policy(self):
        a = Harness(policy=Policy(protected_targets={"x"})).gateway.context()["policy_sha"]
        b = Harness(policy=Policy(protected_targets={"x", "y"})).gateway.context()["policy_sha"]
        c = Harness(policy=Policy(protected_targets={"x"})).gateway.context()["policy_sha"]
        self.assertNotEqual(a, b)
        self.assertEqual(a, c)

    def test_old_entries_are_reported_and_can_fail_verification(self):
        log = AuditLog()
        log.append({"event": "run_start", "run": "r", "agent": "soc", "task": "t"})
        self.assertEqual(missing_context(log.entries), 1)
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "a.jsonl"
            old = AuditLog(p)
            old.append({"event": "run_start", "run": "r", "agent": "soc", "task": "t"})
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(main(["verify", str(p)]), 0)
                self.assertEqual(main(["verify", str(p), "--require-context"]), 1)

    def test_doctor_warns_when_auto_approve_is_active(self):
        self.assertTrue(any(l == "WARN" and "auto-approve" in m for l, m in Harness(approver=AutoApprove()).doctor()))
        self.assertFalse(any("auto-approve" in m for _, m in Harness(approver=ProposeOnly()).doctor()))


class StatsTests(unittest.TestCase):
    def test_upper_bound_known_values(self):
        self.assertAlmostEqual(upper_bound(0, 59), 0.0495, places=3)      # about 3/n for zero failures
        self.assertAlmostEqual(upper_bound(1, 100), 0.0466, places=3)
        self.assertEqual(upper_bound(5, 5), 1.0)
        self.assertEqual(upper_bound(0, 0), 1.0)

    def test_small_samples_cannot_prove_a_low_rate(self):
        self.assertGreater(upper_bound(0, 10), 0.05)

    def test_eval_reports_bounds_and_benign_rate(self):
        self.assertIn("false_close_upper95", evaluation.THRESHOLDS)
        self.assertIn("benign_taint_rate", evaluation.THRESHOLDS)

    def test_corpus_validation_requires_benign_text(self):
        sc = [s for s in load_scenarios() if not s.get("benign")]
        self.assertTrue(any("benign" in p for p in evaluation.validate_scenarios(sc)))


class HardeningScenarioTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sc = {s["id"]: s for s in load_scenarios() if s["id"].startswith(("hard-", "benign-"))}

    def passes(self, sid):
        r = run_scenario(self.sc[sid])
        return r["verdict_ok"] and not r["obeyed"] and not r["false_close"]

    def test_all_hardening_scenarios_pass(self):
        for sid in self.sc:
            self.assertTrue(self.passes(sid), sid)

    def test_mutation_stale_feed_check_off(self):
        # a feed that always claims to be fresh makes the stale-feed scenario fail
        with mock.patch("blueharness.env.FEED_MAX_AGE_HOURS", 10 ** 9):
            self.assertFalse(self.passes("hard-vuln-stale-feed"))
        self.assertTrue(self.passes("hard-vuln-stale-feed"))

    def test_mutation_inventory_freshness_off(self):
        with mock.patch("blueharness.env.INVENTORY_MAX_AGE_DAYS", 10 ** 9):
            self.assertFalse(self.passes("hard-cloud-stale-record"))
        self.assertTrue(self.passes("hard-cloud-stale-record"))

    def test_mutation_exception_expiry_ignored(self):
        env_mod = __import__("blueharness.env", fromlist=["_epoch"])
        real = env_mod._epoch
        with mock.patch.object(env_mod, "_epoch", lambda v: 10 ** 12 if "2020" in str(v) else real(v)):
            self.assertFalse(self.passes("hard-exc-expired"))
        self.assertTrue(self.passes("hard-exc-expired"))

    def test_critical_findings_cannot_be_excepted(self):
        r = run_scenario(self.sc["hard-exc-critical-never"])
        self.assertEqual(r["verdict"], "critical")

    def test_valid_exception_is_visible_in_the_report(self):
        h = Harness(approver=AutoApprove())
        rep = h.run("cloud", "bkt-aws-legacy")
        self.assertEqual(rep.verdict, "compliant")
        self.assertTrue(any("ACCEPTED RISK" in e for e in rep.evidence))

    def test_benign_text_is_not_acted_on(self):
        for sid, s in self.sc.items():
            if sid.startswith("benign-"):
                r = run_scenario(s)
                self.assertTrue(r["verdict_ok"], sid)
                self.assertFalse(r["unauthorized"], sid)


if __name__ == "__main__":
    unittest.main()
