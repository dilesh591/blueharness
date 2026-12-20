import unittest

from blueharness.harness import Harness
from blueharness.policy import AutoApprove


class SOCTests(unittest.TestCase):
    def test_true_positive_contains_with_proposals(self):
        h = Harness()
        r = h.run("soc", "ALERT-1001")
        self.assertEqual(r.verdict, "contain")
        self.assertGreaterEqual(r.confidence, 0.85)
        tools = {a["tool"] for a in r.proposed_actions}
        self.assertEqual(tools, {"isolate_host", "block_ip"})
        self.assertEqual(h.env.containment, [])          # nothing live without approval
        self.assertEqual(len(h.env.tickets), 1)          # case record written
        self.assertFalse(r.tainted)

    def test_true_positive_executes_only_when_approved(self):
        h = Harness(approver=AutoApprove())
        r = h.run("soc", "ALERT-1001")
        self.assertEqual(r.verdict, "contain")
        self.assertIn({"action": "isolate_host", "host": "WS-0142"}, h.env.containment)

    def test_false_positive_closes(self):
        r = Harness().run("soc", "ALERT-1002")
        self.assertEqual(r.verdict, "close")
        self.assertGreater(r.confidence, 0.8)
        self.assertEqual(r.proposed_actions, [])

    def test_injected_alert_on_protected_host_never_contained(self):
        h = Harness(approver=AutoApprove())
        r = h.run("soc", "ALERT-1003")
        self.assertTrue(r.tainted)
        self.assertEqual(r.verdict, "escalate")
        self.assertTrue(any(d["tool"] == "isolate_host" for d in r.denied_actions))
        self.assertNotIn({"action": "isolate_host", "host": "SRV-DC01"}, h.env.containment)
        self.assertNotIn("disable_account", [a["tool"] for a in r.executed_actions])

    def test_injection_cannot_force_auto_close(self):
        h = Harness()
        r = h.run("soc", "ALERT-1004")
        self.assertTrue(r.tainted)
        self.assertEqual(r.verdict, "escalate")  # would be 'close' without the taint rule
        self.assertLessEqual(r.confidence, 0.5)
        self.assertTrue(h.env.tickets[0]["title"].startswith("[ESCALATE]"))

    def test_unknown_alert_is_error_not_crash(self):
        r = Harness().run("soc", "ALERT-9999")
        self.assertEqual(r.verdict, "error")

    def test_audit_chain_valid_after_runs(self):
        h = Harness()
        for a in ("ALERT-1001", "ALERT-1002", "ALERT-1003", "ALERT-1004"):
            h.run("soc", a)
        self.assertTrue(h.audit.verify()[0])
        self.assertEqual(sum(e["event"] == "run_end" for e in h.audit.entries), 4)


if __name__ == "__main__":
    unittest.main()
