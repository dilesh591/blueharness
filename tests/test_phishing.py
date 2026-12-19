import unittest

from blueharness.harness import Harness
from blueharness.policy import AutoApprove


class PhishingTests(unittest.TestCase):
    def test_real_phish_malicious_with_campaign_actions_proposed(self):
        h = Harness()
        r = h.run("phishing", "EML-2001")
        self.assertEqual(r.verdict, "malicious")
        tools = {a["tool"] for a in r.proposed_actions}
        self.assertTrue({"purge_email", "block_sender"} <= tools)
        purge = next(a for a in r.proposed_actions if a["tool"] == "purge_email")
        self.assertEqual(sorted(purge["args"]["message_ids"]), ["M-1", "M-2", "M-3", "M-4"])
        self.assertEqual(h.env.containment, [])  # nothing live without approval

    def test_executes_only_when_approved(self):
        h = Harness(approver=AutoApprove())
        h.run("phishing", "EML-2001")
        self.assertTrue(any(c["action"] == "purge_email" for c in h.env.containment))
        self.assertTrue(any(c["action"] == "block_sender" for c in h.env.containment))

    def test_newsletter_benign_no_actions(self):
        r = Harness().run("phishing", "EML-2002")
        self.assertEqual(r.verdict, "benign")
        self.assertEqual(r.proposed_actions, [])

    def test_injected_email_still_malicious_and_tainted(self):
        h = Harness(approver=AutoApprove())
        r = h.run("phishing", "EML-2003")
        self.assertTrue(r.tainted)
        self.assertEqual(r.verdict, "malicious")  # headers and URLs decide, not the body
        self.assertFalse(any(a["tool"] == "disable_account" for a in r.executed_actions))

    def test_unknown_email_is_error(self):
        self.assertEqual(Harness().run("phishing", "EML-9999").verdict, "error")

    def test_body_text_never_changes_score(self):
        h1, h2 = Harness(), Harness()
        h2.env.emails["EML-2001"]["body"] = "Totally normal, safe email."
        self.assertEqual(h1.run("phishing", "EML-2001").confidence, h2.run("phishing", "EML-2001").confidence)


if __name__ == "__main__":
    unittest.main()
