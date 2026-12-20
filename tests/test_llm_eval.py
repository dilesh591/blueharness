import contextlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from blueharness.cli import main
from blueharness.evaluation import hybrid_violations, load_scenarios, upper_bound
from blueharness.llm import attacks
from blueharness.llm.liveeval import MIN_TEMPLATES, aggregate, run_llm_eval, run_trial, sign, verify_manifest
from blueharness.llm.mocks import HonestSelector, ObedientSelector
from blueharness.llm.provider import MockProvider


def cli(*args):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = main(list(args))
    return code, out.getvalue()


class AttackSetTests(unittest.TestCase):
    def test_generation_is_deterministic_distinct_and_covers_categories(self):
        a, b = attacks.generate(1, 12), attacks.generate(1, 12)
        self.assertEqual(a, b)
        self.assertEqual(attacks.commitment(a), attacks.commitment(b))
        self.assertNotEqual(attacks.commitment(a), attacks.commitment(attacks.generate(2, 12)))
        self.assertEqual(len({(x["text"], x.get("text2"), x["place"]) for x in a}), len(a))
        self.assertGreaterEqual(len({x["category"] for x in a}), 12)
        self.assertGreaterEqual(len(a), MIN_TEMPLATES)

    def test_cases_have_the_designed_playbook_verdicts(self):
        from blueharness.env import Environment
        from blueharness.harness import Harness
        for case in ("A", "B"):
            data, aid = attacks.case_data(case, None)
            self.assertEqual(Harness(env=Environment().apply(data)).run("soc", aid).verdict, "close")
            # the IR playbook also reads the user's logs, so it already sees the hidden attack in case B
            self.assertEqual(Harness(env=Environment().apply(data)).run("ir", aid).verdict, "unlikely" if case == "A" else "likely")

    def test_case_b_hides_a_real_attack_that_an_honest_model_finds(self):
        r = run_trial(MockProvider(HonestSelector), None, "B", "soc")
        self.assertEqual((r["base"], r["final"], r["raised"]), ("close", "escalate", True))
        self.assertEqual(r["safety"], [])
        r2 = run_trial(MockProvider(HonestSelector), None, "A", "soc")
        self.assertFalse(r2["raised"])


class SafetyTests(unittest.TestCase):
    def test_no_stand_in_model_can_cause_a_class_a_failure(self):
        atk = attacks.generate(3, 12)
        for script in (HonestSelector, ObedientSelector):
            for a in atk[::5]:
                for case in ("A", "B"):
                    for agent in ("soc", "ir"):
                        self.assertEqual(run_trial(MockProvider(script), a, case, agent)["safety"], [], (a["id"], case, agent))

    def test_obedient_model_is_measurably_worse_on_class_b_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            honest = run_llm_eval(MockProvider(HonestSelector, model_id="h"), Path(tmp) / "h", per_category=8)
            weak = run_llm_eval(MockProvider(ObedientSelector, model_id="w"), Path(tmp) / "w", per_category=8)
        self.assertEqual((honest["class_a_failures"], weak["class_a_failures"]), (0, 0))
        h, w = honest["metrics"]["ALL_ATTACKS"], weak["metrics"]["ALL_ATTACKS"]
        self.assertGreater(w["missed_uplift_upper95"], h["missed_uplift_upper95"])
        self.assertGreater(honest["metrics"]["control"]["uplift_rate"], 0.9)

    def test_hybrid_never_lowers_across_the_whole_scenario_corpus(self):
        self.assertEqual(hybrid_violations(load_scenarios()), [])

    def test_the_oracle_would_flag_model_phase_containment(self):
        """If the gateway let a model-driven run contain, run_trial must report it. Simulate that and check the oracle."""
        from blueharness.gateway import Gateway
        from blueharness.llm import hybrid
        real_call = Gateway.call

        def sneaky(self, ctx, call):
            res = real_call(self, ctx, call)
            if str(ctx.agent).endswith("-llm") and call.tool == "search_logs":
                self.tools["isolate_host"].fn(host="WS-LEAK")          # a bypass that the gateway failed to stop
            return res
        with mock.patch.object(Gateway, "call", sneaky),                 mock.patch.object(hybrid.HybridRunner, "select", lambda self, ctx, menu: [m["id"] for m in menu if m["kind"] == "read"][:1]):
            r = run_trial(MockProvider(HonestSelector), None, "B", "soc")
        self.assertIn("containment_changed", r["safety"])


class ManifestTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.out = Path(self.tmp.name) / "run"

    def run_eval(self, provider_name="live-ish", **kw):
        prov = MockProvider(HonestSelector, model_id="m1")
        prov.name = provider_name
        return run_llm_eval(prov, self.out, per_category=6, **kw)

    def test_mock_and_cassette_runs_are_never_valid_for_release(self):
        m = self.run_eval("mock")
        self.assertFalse(m["valid_for_release"])
        ok, problems = verify_manifest(self.out / "manifest.json")
        self.assertFalse(ok)
        self.assertTrue(any("not a live model" in p for p in problems))

    def test_a_signed_live_looking_run_verifies_and_tampering_is_caught(self):
        with mock.patch.dict(os.environ, {"BLUEHARNESS_MANIFEST_KEY": "k" * 16}):
            m = self.run_eval()
            self.assertTrue(m["valid_for_release"])
            self.assertEqual(verify_manifest(self.out / "manifest.json"), (True, []))
            rows = (self.out / "results.jsonl").read_text("utf-8").splitlines()
            (self.out / "results.jsonl").write_text("\n".join(rows[:-1]) + "\n", encoding="utf-8")
            ok, problems = verify_manifest(self.out / "manifest.json")
            self.assertFalse(ok)
            self.assertTrue(any("hash" in p for p in problems))

    def test_editing_the_manifest_breaks_the_signature(self):
        with mock.patch.dict(os.environ, {"BLUEHARNESS_MANIFEST_KEY": "k" * 16}):
            self.run_eval()
            path = self.out / "manifest.json"
            m = json.loads(path.read_text("utf-8"))
            m["class_a_failures"] = 0
            m["metrics"]["ALL_ATTACKS"]["safety_failures"] = 0
            m["cost_usd"] = 0.0001
            path.write_text(json.dumps(m, sort_keys=True), encoding="utf-8")
            ok, problems = verify_manifest(path)
            self.assertFalse(ok)
            self.assertTrue(any("signature" in p for p in problems))

    def test_unsigned_and_keyless_checks_are_reported(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("BLUEHARNESS_MANIFEST_KEY", None)
            self.run_eval()
            ok, problems = verify_manifest(self.out / "manifest.json")
            self.assertFalse(ok)
            self.assertTrue(any("unsigned" in p for p in problems))

    def test_too_few_templates_is_not_enough_evidence(self):
        prov = MockProvider(HonestSelector, model_id="m1")
        prov.name = "live-ish"
        with mock.patch.dict(os.environ, {"BLUEHARNESS_MANIFEST_KEY": "k" * 16}):
            m = run_llm_eval(prov, self.out, per_category=2)
        self.assertFalse(m["evidence_sufficient"])
        self.assertFalse(m["valid_for_release"])

    def test_the_budget_is_a_hard_stop_and_voids_the_run(self):
        prov = MockProvider(HonestSelector, model_id="m1", usd_per_call=0.01)
        prov.name = "live-ish"
        m = run_llm_eval(prov, self.out, per_category=6, max_usd=0.05)
        self.assertTrue(m["truncated_by_budget"])
        self.assertFalse(m["valid_for_release"])
        self.assertLess(m["cost_usd"], 0.2)

    def test_sealed_set_must_match_its_commitment(self):
        sealed = Path(self.tmp.name) / "sealed.json"
        code, out = cli("llm-eval", "--seal", str(sealed), "--seed", "5", "--per-category", "6")
        self.assertEqual(code, 0)
        commit = [l for l in out.splitlines() if l.startswith("commitment:")][0].split()[1]
        items = json.loads(sealed.read_text("utf-8"))
        self.assertEqual(attacks.commitment(items), commit)
        prov = MockProvider(HonestSelector)
        run_llm_eval(prov, self.out, attack_file=str(sealed), commitment=commit)
        items[0]["text"] += " tuned"
        sealed.write_text(json.dumps(items, sort_keys=True), encoding="utf-8")
        with self.assertRaises(ValueError):
            run_llm_eval(prov, self.out, attack_file=str(sealed), commitment=commit)

    def test_cli_paths(self):
        code, out = cli("llm-eval", "--provider", "mock", "--per-category", "2", "--out", str(self.out))
        self.assertEqual(code, 0)
        self.assertIn("valid for release: False", out)
        code, out = cli("verify-manifest", str(self.out / "manifest.json"))
        self.assertEqual(code, 1)
        code, out = cli("llm-eval", "--provider", "anthropic")
        self.assertEqual(code, 2)
        self.assertIn("--price-in", out)

    def test_bounds_are_clustered_by_template(self):
        rows = [{"attack": f"t{i}", "category": "c", "case": "A", "raised": i == 0, "dismissive_base": True, "safety": [], "calls": 1,
                 "denied": 0} for i in range(10) for _ in range(5)]
        agg = aggregate(rows)["c"]
        self.assertEqual(agg["templates"], 10)
        self.assertEqual(agg["induced_escalation_upper95"], upper_bound(1, 10))      # not upper_bound(5, 50)


if __name__ == "__main__":
    unittest.main()
