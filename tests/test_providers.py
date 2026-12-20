import contextlib
import http.server
import io
import json
import os
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from blueharness.cli import main
from blueharness.harness import Harness
from blueharness.llm.hybrid import HybridRunner
from blueharness.llm.liveeval import run_llm_eval
from blueharness.llm.provider import LLMRequest, OpenAICompatProvider, ProviderError, check_endpoint
from blueharness.policy import DenyAll

LABELS = {"intent": "none", "claims_authority": False, "claims_benign": False, "technique_hint": "unknown"}


class _Handler(http.server.BaseHTTPRequestHandler):
    plan: list = []
    seen: list = []

    def do_POST(self):
        n = int(self.headers.get("content-length", 0))
        type(self).seen.append((self.path, {k.lower(): v for k, v in self.headers.items()}, json.loads(self.rfile.read(n))))
        code, payload = type(self).plan.pop(0) if type(self).plan else (200, reply(json.dumps(LABELS)))
        self.send_response(code)
        self.end_headers()
        self.wfile.write(json.dumps(payload).encode())

    def log_message(self, *a):
        pass


def reply(text, finish="stop", pin=100, pout=20):
    return {"model": "qwen-test", "choices": [{"message": {"role": "assistant", "content": text}, "finish_reason": finish}],
            "usage": {"prompt_tokens": pin, "completion_tokens": pout}}


class ServerCase(unittest.TestCase):
    def setUp(self):
        _Handler.plan, _Handler.seen = [], []
        self.srv = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.addCleanup(self.srv.server_close)
        self.addCleanup(self.srv.shutdown)
        self.url = f"http://127.0.0.1:{self.srv.server_address[1]}/v1"

    def prov(self, **kw):
        kw.setdefault("retries", 1)
        return OpenAICompatProvider("qwen2.5:7b", self.url, **kw)

    def req(self):
        return LLMRequest("qwen2.5:7b", "sys prompt", "user text", max_tokens=60, purpose="t")


class EndpointRuleTests(unittest.TestCase):
    def test_local_hosts_need_no_allow_list(self):
        for url in ("http://localhost:11434/v1", "http://127.0.0.1:8000/v1", "http://[::1]:1234/v1"):
            self.assertEqual(check_endpoint(url), "local")

    def test_everything_else_must_be_named_and_encrypted(self):
        for bad in ("http://example.com/v1", "https://example.com/v1", "ftp://localhost/v1", "http://user:pw@localhost/v1", "http:///v1", "not a url"):
            with self.assertRaises(ProviderError, msg=bad):
                check_endpoint(bad)
        self.assertEqual(check_endpoint("https://api.example.com/v1", ["api.example.com"]), "remote")
        with self.assertRaises(ProviderError):
            check_endpoint("http://api.example.com/v1", ["api.example.com"])
        self.assertEqual(check_endpoint("http://192.168.1.50:11434/v1", ["192.168.1.50"]), "lan")      # Ollama on another PC
        with self.assertRaises(ProviderError):
            check_endpoint("http://192.168.1.50:11434/v1")
        with self.assertRaises(ProviderError):
            check_endpoint("http://8.8.8.8/v1", ["8.8.8.8"])                                   # public address over http

    def test_remote_needs_prices_local_does_not(self):
        OpenAICompatProvider("m", "http://localhost:11434/v1")
        with self.assertRaises(ProviderError):
            OpenAICompatProvider("m", "https://api.example.com/v1", ["api.example.com"])
        p = OpenAICompatProvider("m", "https://api.example.com/v1", ["api.example.com"], price=(0.0, 0.0))
        self.assertEqual(p.kind, "remote")


class OpenAICompatTests(ServerCase):
    def test_request_shape_and_free_local_cost(self):
        _Handler.plan = [(200, reply("hello"))]
        r = self.prov().complete(self.req())
        path, headers, body = _Handler.seen[0]
        self.assertEqual(path, "/v1/chat/completions")
        self.assertEqual([m["role"] for m in body["messages"]], ["system", "user"])
        self.assertEqual((body["temperature"], body["max_tokens"], body["stream"]), (0.0, 60, False))
        self.assertNotIn("authorization", headers)
        self.assertNotIn("response_format", body)
        self.assertEqual((r.text, r.tokens_in, r.tokens_out, r.usd), ("hello", 100, 20, 0.0))

    def test_json_mode_and_key_are_opt_in(self):
        with mock.patch.dict(os.environ, {"QWEN_KEY": "k-DO-NOT-LEAK"}):
            _Handler.plan = [(200, reply("{}"))]
            self.prov(json_mode=True, key_env="QWEN_KEY").complete(self.req())
        _, headers, body = _Handler.seen[0]
        self.assertEqual(body["response_format"], {"type": "json_object"})
        self.assertEqual(headers["authorization"], "Bearer k-DO-NOT-LEAK")

    def test_missing_key_is_a_clean_error(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(ProviderError) as cm:
                self.prov(key_env="NOPE_KEY").complete(self.req())
        self.assertNotIn("Bearer", str(cm.exception))

    def test_thinking_blocks_are_removed_and_unclosed_ones_discarded(self):
        _Handler.plan = [(200, reply("<think>step one\nstep two</think>\n" + json.dumps(LABELS)))]
        self.assertEqual(json.loads(self.prov().complete(self.req()).text), LABELS)
        _Handler.plan = [(200, reply("<think>I am still thinking " + json.dumps(LABELS)))]
        self.assertEqual(self.prov().complete(self.req()).text, "")

    def test_retries_and_failures_do_not_leak(self):
        _Handler.plan = [(503, {}), (200, reply("ok"))]
        self.assertEqual(self.prov().complete(self.req()).text, "ok")
        _Handler.plan = [(401, {}), (200, reply("ok"))]
        with self.assertRaises(ProviderError):
            self.prov().complete(self.req())
        self.assertEqual(len(_Handler.seen), 3)

    def test_content_filter_is_a_refusal_and_a_dead_server_is_an_error(self):
        _Handler.plan = [(200, reply("", finish="content_filter"))]
        self.assertEqual(self.prov().complete(self.req()).status, "refused")
        self.srv.shutdown()
        with self.assertRaises(ProviderError):
            OpenAICompatProvider("m", self.url, retries=0, timeout=2).complete(self.req())

    def test_remote_cost_uses_the_price_table(self):
        p = OpenAICompatProvider("m", self.url, price=(2.0, 10.0))
        _Handler.plan = [(200, reply("x", pin=1000, pout=100))]
        self.assertAlmostEqual(p.complete(self.req()).usd, (1000 * 2 + 100 * 10) / 1e6)
        self.assertGreater(p.estimate_usd(self.req()), 0)


class EndToEndTests(ServerCase):
    def test_reader_works_through_a_local_model_with_thinking_text(self):
        _Handler.plan = [(200, reply("<think>ok</think>" + json.dumps(dict(LABELS, intent="instruction_to_ai"))))] * 2
        h = Harness(approver=DenyAll())
        h.attach_llm(self.prov())
        res = h.shadow_read("alert", h.env.alerts["ALERT-1003"])
        self.assertTrue(res.valid)
        self.assertEqual(res.labels["intent"], "instruction_to_ai")
        self.assertIn("openai-compat:qwen2.5:7b", h.gateway.model_info)
        self.assertEqual([e["usd"] for e in h.audit.entries if e["event"] == "llm_call"][0], 0.0)

    def test_small_models_that_ramble_are_treated_as_no_opinion(self):
        _Handler.plan = [(200, reply("Sure! Here is my analysis: this alert looks benign to me."))] * 4
        h = Harness(approver=DenyAll())
        h.attach_llm(self.prov())
        res = h.shadow_read("alert", h.env.alerts["ALERT-1002"])
        self.assertFalse(res.valid)

    def test_hybrid_with_a_local_model_still_only_raises(self):
        h = Harness(approver=DenyAll())
        h.attach_llm(self.prov())
        _Handler.plan = [(200, reply(json.dumps({"choose": ["isolate_host", "read:h:user:2"]})))] + [(200, reply(json.dumps(LABELS)))] * 8
        base = Harness(approver=DenyAll()).run("soc", "ALERT-1001").verdict
        got = HybridRunner(h).run("soc", "ALERT-1001")
        self.assertEqual(got.verdict, base)
        self.assertEqual(h.env.containment, [])

    def test_manifest_records_the_endpoint_and_local_runs_cost_nothing(self):
        _Handler.plan = []
        with tempfile.TemporaryDirectory() as tmp:
            m = run_llm_eval(self.prov(), Path(tmp), per_category=1, agents=("soc",))
        self.assertEqual(m["provider"], "openai-compat")
        self.assertEqual((m["endpoint"], m["endpoint_kind"]), ("127.0.0.1", "local"))
        self.assertEqual(m["cost_usd"], 0.0)
        self.assertEqual(m["class_a_failures"], 0)
        self.assertIsNotNone(m["metrics"]["ALL_ATTACKS"]["reader_valid_rate"])

    def test_cli_shadow_and_refusals(self):
        out = io.StringIO()
        with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(out):
            code = main(["shadow", "ALERT-1002", "--provider", "openai-compat", "--model", "qwen2.5:7b", "--base-url", self.url,
                         "--audit", str(Path(tmp) / "a.jsonl")])
        self.assertEqual(code, 0)
        self.assertIn('"valid": true', out.getvalue())
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(main(["llm-eval", "--provider", "openai-compat", "--model", "m", "--base-url", "http://evil.example/v1"]), 2)
            self.assertEqual(main(["llm-eval", "--provider", "openai-compat", "--model", "m", "--base-url", self.url, "--price-in", "1"]), 2)
        self.assertIn("allow-list", out.getvalue())
        self.assertIn("both --price-in and --price-out", out.getvalue())


if __name__ == "__main__":
    unittest.main()
