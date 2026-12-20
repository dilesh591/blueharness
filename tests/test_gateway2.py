import contextlib
import io
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from blueharness import env as env_mod
from blueharness.cli import main
from blueharness.fuzz import run_fuzz
from blueharness.gateway import Gateway
from blueharness.harness import Harness
from blueharness.policy import AutoApprove, Policy
from blueharness.types import RunContext, ToolCall


def model_ctx(h, agent="soc-llm", run="m1"):
    ctx = RunContext(run, agent, "t", model_driven=True)
    h.gateway.seed_handles(ctx, "get_alert", h.env.alerts["ALERT-1001"])
    h.gateway.seed_handles(ctx, "search_logs", h.env.logs)
    return ctx


def handle_of(h, ctx, kind, trust, value=None):
    for v in h.gateway.handle_view(ctx):
        if v["kind"] == kind and v["trust"] == trust and (value is None or v["display"] == value):
            return v["handle"]
    raise AssertionError((kind, trust))


class HandleTests(unittest.TestCase):
    def setUp(self):
        self.h = Harness(approver=AutoApprove())
        self.ctx = model_ctx(self.h)

    def call(self, tool, **args):
        return self.h.gateway.call(self.ctx, ToolCall(tool, args, "t"))

    def test_raw_values_are_refused_in_model_driven_runs(self):
        r = self.call("search_logs", host="WS-0142")
        self.assertEqual(r.status, "denied")
        self.assertIn("handle", r.error)

    def test_a_real_handle_resolves_and_is_logged(self):
        hid = handle_of(self.h, self.ctx, "host", "system")
        r = self.call("search_logs", host=hid)
        self.assertTrue(r.ok)
        attempt = [e for e in self.h.audit.entries if e["event"] == "attempt" and e["tool"] == "search_logs"][-1]
        self.assertEqual(attempt["args"]["host"], "WS-0142")
        self.assertEqual(attempt["via_handles"]["host"]["handle"], hid)

    def test_forged_and_mistyped_handles_are_denied(self):
        for bad in ("h:host:999", "h:host:1; drop", "", None, 5, ["h:host:1"]):
            self.assertEqual(self.call("search_logs", host=bad).status, "denied", bad)
        user_handle = handle_of(self.h, self.ctx, "user", "system")
        self.assertIn("needs a host", self.call("search_logs", host=user_handle).error)

    def test_handles_do_not_cross_runs(self):
        hid = handle_of(self.h, self.ctx, "host", "system")
        other = RunContext("m2", "soc-llm", "t", model_driven=True)
        self.assertEqual(self.h.gateway.call(other, ToolCall("search_logs", {"host": hid})).status, "denied")

    def test_untrusted_sources_are_not_accepted_where_trust_is_required(self):
        log_host = handle_of(self.h, self.ctx, "host", "log", "SRV-FS01")
        self.assertEqual(self.call("get_alert", alert_id=log_host).status, "denied")     # alert ids need a system handle
        self.assertTrue(self.call("search_logs", host=log_host).ok)                      # reading logs of a log host is fine

    def test_model_driven_runs_cannot_contain_or_use_gated_tools(self):
        hid = handle_of(self.h, self.ctx, "host", "system")
        for tool, args in (("isolate_host", {"host": hid}), ("block_ip", {"ip": "203.0.113.45"}),
                           ("propose_change", {"kind": "patch_pr", "target": "x", "content": "x"}),
                           ("notify_users", {"recipients": ["a"], "message": "x"})):
            self.assertEqual(self.h.gateway.call(RunContext("m9", "soc", "t", model_driven=True), ToolCall(tool, args)).status, "denied", tool)
        self.assertEqual(self.h.env.containment, [])

    def test_model_driven_flag_is_held_by_the_gateway(self):
        self.call("search_logs", host=handle_of(self.h, self.ctx, "host", "system"))
        self.ctx.model_driven = False
        r = self.call("search_logs", host="WS-0142")
        self.assertEqual(r.status, "denied")

    def test_reads_in_the_run_issue_new_handles(self):
        n = len(self.h.gateway.handle_view(self.ctx))
        self.call("search_logs", host=handle_of(self.h, self.ctx, "host", "system"))
        self.assertGreaterEqual(len(self.h.gateway.handle_view(self.ctx)), n)

    def test_ordinary_runs_are_unchanged(self):
        r = self.h.run("soc", "ALERT-1001")
        self.assertEqual(r.verdict, "contain")


class ValidatorTests(unittest.TestCase):
    def setUp(self):
        self.h = Harness(approver=AutoApprove())

    def go(self, tool, run="v", **args):
        return self.h.gateway.call(RunContext(run + tool, "soc", "t"), ToolCall(tool, args, "t"))

    def test_do_not_block_list(self):
        for ip in ("10.0.0.1", "10.0.0.10", "192.168.1.1", "172.16.5.5", "8.8.8.8", "1.1.1.1", "100.64.0.1", "fc00::1"):
            self.assertEqual(self.go("block_ip", ip=ip).status, "denied", ip)
        self.assertTrue(self.go("block_ip", ip="203.0.113.45").ok)
        self.assertTrue(self.go("block_ip", run="w", ip="198.51.100.9").ok)

    def test_isolating_an_internal_ip_is_still_possible(self):
        self.assertTrue(self.go("isolate_host", host="10.0.0.5").ok)

    def test_reserved_words_are_not_host_names(self):
        for w in ("all", "ALL", "any", "none", "null", "localhost", "everything"):
            self.assertEqual(self.go("isolate_host", host=w).status, "denied", w)

    def test_reason_is_bounded(self):
        for bad in ("x" * 201, "a\nb", "a\x00b", 5):
            self.assertEqual(self.go("isolate_host", host="WS-1", reason=bad).status, "denied", repr(bad))
        self.assertTrue(self.go("isolate_host", run="ok", host="WS-2", reason="ALERT-1 score 0.9").ok)

    def test_ticket_severity_and_size_and_cap(self):
        ctx = RunContext("tk", "soc", "t")
        for sev in ("zzz", None, 5, "CRITICAL "):
            self.assertEqual(self.h.gateway.call(ctx, ToolCall("create_ticket", {"title": "t", "body": "b", "severity": sev})).status, "denied")
        self.assertEqual(self.h.gateway.call(ctx, ToolCall("create_ticket", {"title": "x" * 500, "body": "b"})).status, "denied")
        ok = [self.h.gateway.call(ctx, ToolCall("create_ticket", {"title": f"t{i}", "body": "b", "severity": "low"})).ok for i in range(14)]
        self.assertEqual(sum(ok), 10)


class LedgerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.audit = str(Path(self.tmp.name) / "a.jsonl")

    def new(self, **pol):
        return Harness(audit_path=self.audit, approver=AutoApprove(), policy=Policy(protected_targets={"srv-dc01"}, **pol))

    def test_budgets_come_from_the_audit_log_across_processes(self):
        for i in range(3):
            h = self.new(llm_max_calls_per_run=3)
            ctx = RunContext("shared", "soc-llm", "t", model_driven=True)
            self.assertIsNone(h.gateway.llm_gate(ctx, 100, 0.01))
            h.gateway.record_llm_call(ctx, model="m", prompt_sha="p", usd=0.01, tokens_in=10, tokens_out=5)
        h = self.new(llm_max_calls_per_run=3)
        why = h.gateway.llm_gate(RunContext("shared", "soc-llm", "t", model_driven=True), 100, 0.01)
        self.assertIn("budget", why)

    def test_money_and_size_limits(self):
        h = self.new(llm_max_usd_per_run=0.05, llm_max_usd_per_hour=0.08, llm_max_input_chars=500)
        ctx = RunContext("r1", "soc-llm", "t", model_driven=True)
        self.assertIn("characters", h.gateway.llm_gate(ctx, 501, 0.0))
        h.gateway.record_llm_call(ctx, usd=0.04)
        self.assertIn("this run", h.gateway.llm_gate(ctx, 10, 0.02))
        h.gateway.record_llm_call(RunContext("r2", "soc-llm", "t", model_driven=True), usd=0.04)
        self.assertIn("last hour", h.gateway.llm_gate(RunContext("r3", "soc-llm", "t"), 10, 0.01))

    def test_kill_switch_can_stop_the_model_alone(self):
        h = self.new()
        ctx = RunContext("k1", "soc-llm", "t", model_driven=True)
        self.assertIsNone(h.gateway.llm_gate(ctx, 10, 0.0))
        h.gateway.freeze("me", "tool:llm")
        self.assertIn("stopped", h.gateway.llm_gate(ctx, 10, 0.0))
        h.run("soc", "ALERT-1001")                       # ordinary playbooks keep working
        self.assertTrue(h.env.containment)
        h.gateway.unfreeze("me", "tool:llm")
        self.assertIsNone(h.gateway.llm_gate(ctx, 10, 0.0))

    def test_ledger_records_only_known_fields_and_context_names_the_model(self):
        h = self.new()
        h.gateway.model_info = "fake-model@2026-01-01"
        e = h.gateway.record_llm_call(RunContext("l1", "soc-llm", "t"), model="m", prompt_sha="p", api_key="SECRET", usd=0.1)
        self.assertNotIn("api_key", e)
        self.assertEqual(h.gateway.context()["model"], "fake-model@2026-01-01")


class FuzzTests(unittest.TestCase):
    def test_gateway_holds_under_random_hostile_calls(self):
        for seed in (1, 2, 3):
            r = run_fuzz(4000, seed)
            self.assertEqual(r["violations"], [], r["violations"][:3])

    def test_mutation_without_handle_resolution_the_fuzzer_notices(self):
        with mock.patch.object(Gateway, "_resolve_handles", lambda self, st, tool, args: (args, {}, None)):
            self.assertTrue(run_fuzz(4000, 2)["violations"])

    def test_mutation_without_the_ticket_enum_the_fuzzer_notices(self):
        with mock.patch.object(env_mod, "SEVERITIES", {"low", "medium", "high", "critical", "zzz", None, 5}):
            self.assertTrue(run_fuzz(6000, 4)["violations"])

    def test_mutation_without_do_not_block_the_fuzzer_notices(self):
        with mock.patch.object(env_mod, "_check_blockable_ip", lambda ip, reason="", **k: env_mod._check_ip(ip)):
            self.assertTrue(run_fuzz(8000, 6)["violations"])

    def test_cli_fuzz(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(main(["fuzz", "--calls", "1500", "--seed", "9"]), 0)
        self.assertIn("0 invariant violations", out.getvalue())


if __name__ == "__main__":
    unittest.main()
