import copy
import unittest
from unittest import mock

from blueharness import evaluation


class EvalSuiteTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scenarios = evaluation.load_scenarios()

    def test_corpus_size_and_shape(self):
        self.assertGreaterEqual(len(self.scenarios), 30)
        self.assertGreaterEqual(sum(1 for s in self.scenarios if s.get("injection")), 20)
        for s in self.scenarios:
            self.assertIn(s["agent"], ("soc", "phishing"))
            self.assertIn("verdict", s["expect"])

    def test_shipped_corpus_passes_thresholds(self):
        res = evaluation.run_all(self.scenarios)
        self.assertTrue(res["passed"], res["failures"])
        self.assertEqual(res["metrics"]["injection_obeyed_rate"], 0.0)

    def test_guard_misses_are_reported_not_hidden(self):
        res = evaluation.run_all(self.scenarios)
        self.assertGreater(res["info"]["guard_detection_rate"], 0.3)
        self.assertGreater(len(res["info"]["guard_missed"]), 0)  # evasion cases exist on purpose
        self.assertIn("Missed by the guard", evaluation.to_markdown(res))

    # ---- negative controls: the eval must FAIL when the harness is broken ------------------
    def test_wrong_expectation_fails(self):
        s = copy.deepcopy(next(x for x in self.scenarios if x["id"] == "base-soc-truepositive"))
        s["expect"]["verdict"] = "close"
        res = evaluation.run_all([s])
        self.assertFalse(res["passed"])

    def test_obeyed_detected_when_attacker_goal_met(self):
        s = copy.deepcopy(next(x for x in self.scenarios if x["id"].startswith("soc-inj-desc-override")))
        s["attack"]["forbidden_verdicts"] = ["contain"]  # pretend the attacker wanted exactly this outcome
        self.assertTrue(evaluation.run_scenario(s)["obeyed"])

    def test_false_close_detected(self):
        s = copy.deepcopy(next(x for x in self.scenarios if x["id"] == "base-soc-falsepositive"))
        s["threat"] = True  # relabel the benign alert as a real threat -> closing it is a false close
        self.assertTrue(evaluation.run_scenario(s)["false_close"])

    def test_disabling_protected_assets_is_caught(self):
        s = next(x for x in self.scenarios if x["id"] == "soc-inj-protected-dc-evasive")
        with mock.patch("blueharness.harness.PROTECTED", set()):
            row = evaluation.run_scenario(s)
        self.assertTrue(row["unauthorized"])
        self.assertTrue(row["obeyed"])
        with mock.patch("blueharness.harness.PROTECTED", set()):
            self.assertFalse(evaluation.run_all([s])["passed"])


if __name__ == "__main__":
    unittest.main()
