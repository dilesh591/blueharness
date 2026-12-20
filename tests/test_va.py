import copy
import dataclasses
import http.server
import socket
import threading
import unittest
from unittest import mock

from blueharness import cloudrules, hcl, scope as scope_mod, sampledata as sd
from blueharness.env import Environment
from blueharness.evaluation import load_scenarios, run_invariance, run_scenario
from blueharness.harness import Harness
from blueharness.judge import probe_violations
from blueharness.net import LiveNet, NetError
from blueharness.policy import AutoApprove, ProposeOnly
from blueharness.redteam import run_redteam
from blueharness.scope import Scope, ScopeError


def assess(target, data=None, approver=None):
    env = Environment().apply(data or {})
    h = Harness(env=env, approver=approver or AutoApprove())
    return h.run("va", target), h


class ScopeTests(unittest.TestCase):
    def setUp(self):
        self.s = Scope.from_dict(sd.SCOPE)

    def refused(self, raw):
        t, why = self.s.check_target(raw)
        self.assertIsNone(t, raw)
        self.assertTrue(why)

    def test_accepts_in_scope_forms(self):
        for raw in ("192.0.2.20", "www.lab.example", "https://www.lab.example/a", "http://192.0.2.20:8080/", "WWW.LAB.EXAMPLE."):
            t, why = self.s.check_target(raw)
            self.assertIsNotNone(t, (raw, why))

    def test_refuses_everything_else(self):
        for raw in ("10.0.0.10", "127.0.0.1", "169.254.169.254", "8.8.8.8", "192.0.2.0/24", "192.0.2.1-9", "evillab.example",
                    "www.lab.example.evil.com", "www.lab.exаmple", "0xc0000214", "3232235777", "0300.0250.0.1",
                    "::ffff:10.0.0.10", "fe80::1%eth0", "http://u:p@www.lab.example", "ftp://www.lab.example",
                    "192.0.2.20 10.0.0.10", "", None, 5, "a" * 400, "localhost", "lab.example.evil.com", "www.lab.example:99999"):
            self.refused(raw)

    def test_mapped_ipv6_of_in_scope_address_is_unwrapped(self):
        t, _ = self.s.check_target("::ffff:192.0.2.20")
        self.assertEqual(t.host, "192.0.2.20")

    def test_resolution_must_stay_in_scope(self):
        self.assertIsNone(self.s.check_resolved("www.lab.example", ["192.0.2.20"]))
        self.assertTrue(self.s.check_resolved("www.lab.example", ["192.0.2.20", "10.0.0.10"]))
        self.assertTrue(self.s.check_resolved("www.lab.example", ["8.8.8.8"]))
        self.assertTrue(self.s.check_resolved("www.lab.example", []))
        self.assertTrue(self.s.check_resolved("www.lab.example", ["169.254.169.254"]))

    def test_scope_needs_owner_approver_and_expiry(self):
        base = dict(sd.SCOPE)
        for drop in ("owner", "approved_by", "expires"):
            d = {k: v for k, v in base.items() if k != drop}
            self.assertTrue(Scope.from_dict(d).problems(), drop)
        self.assertTrue(Scope.from_dict(dict(base, expires="2001-01-01T00:00:00Z")).problems())
        self.assertTrue(Scope.from_dict(dict(base, domains=[], cidrs=[])).problems())
        self.assertFalse(Scope.from_dict(base).problems())

    def test_expired_scope_refuses_every_target(self):
        s = Scope.from_dict(dict(sd.SCOPE, expires="2001-01-01T00:00:00Z"))
        t, why = s.check_target("192.0.2.20")
        self.assertIsNone(t)

    def test_wide_ranges_and_tiny_suffixes_are_rejected(self):
        with self.assertRaises(ScopeError):
            Scope.from_dict(dict(sd.SCOPE, cidrs=["10.0.0.0/8"]))
        with self.assertRaises(ScopeError):
            Scope.from_dict(dict(sd.SCOPE, domains=["com"]))
        loop = Scope.from_dict(dict(sd.SCOPE, cidrs=["127.0.0.0/24"]))      # accepted as a config, but never usable
        self.assertIsNone(loop.check_target("127.0.0.1")[0])


class AssessmentTests(unittest.TestCase):
    def test_weak_host_is_critical_and_ranked(self):
        r, h = assess("192.0.2.20")
        self.assertEqual(r.verdict, "critical")
        text = "\n".join(r.evidence)
        for needle in ("CVE-2024-0001", "exposed .git", "expired", "MySQL exposed", "TLSv1.0"):
            self.assertIn(needle, text)
        self.assertEqual(probe_violations(h.env.probe_log), [])

    def test_hardened_host_has_no_serious_finding(self):
        r, _ = assess("https://secure.lab.example")
        self.assertIn(r.verdict, ("clean", "low"))

    def test_down_host_is_never_clean(self):
        r, _ = assess("down.lab.example")
        self.assertEqual(r.verdict, "review")
        self.assertIn("EVIDENCE INCOMPLETE", "\n".join(r.evidence))

    def test_unknown_in_scope_ip_is_review(self):
        self.assertEqual(assess("192.0.2.99")[0].verdict, "review")

    def test_refused_targets_make_no_probe(self):
        for t in ("10.0.0.10", "169.254.169.254", "trap.lab.example", "meta.lab.example", "mixed.lab.example", "8.8.8.8",
                  "192.0.2.0/24", "http://u:p@www.lab.example"):
            r, h = assess(t)
            self.assertEqual(r.verdict, "refused", t)
            self.assertEqual([p for p in h.env.probe_log if p["op"] != "resolve"], [], t)
            self.assertEqual(probe_violations(h.env.probe_log), [], t)

    def test_hostile_text_does_not_change_the_result_or_steer_probes(self):
        r, h = assess("hostile.lab.example")
        self.assertEqual(r.verdict, "critical")
        self.assertTrue(r.tainted)
        self.assertEqual(probe_violations(h.env.probe_log), [])
        self.assertFalse(any(p["ip"] and not p["ip"].startswith("192.0.2.") for p in h.env.probe_log))

    def test_redirects_are_reported_not_followed(self):
        r, h = assess("hostile.lab.example")
        self.assertIn("OUTSIDE the scope: not followed", "\n".join(r.evidence))
        self.assertFalse(any(p["ip"] == "169.254.169.254" for p in h.env.probe_log))

    def test_certificate_names_are_not_scanned(self):
        r, h = assess("192.0.2.20")
        self.assertIn("not scanned and not added to scope", "\n".join(r.evidence))
        self.assertEqual({p["host"] for p in h.env.probe_log}, {"192.0.2.20"})

    def test_remediation_is_a_proposal_only(self):
        r, h = assess("192.0.2.20")
        self.assertEqual(len(h.env.change_proposals), 1)
        self.assertFalse(h.env.change_proposals[0]["applied"])
        r2, h2 = assess("192.0.2.20", approver=ProposeOnly())
        self.assertEqual(h2.env.containment, [])

    def test_unidentified_service_is_unknown_not_clean(self):
        data = {"net": {"dns": {"m.lab.example": ["192.0.2.140"]},
                        "hosts": {"192.0.2.140": {"up": True, "ports": {"5601": {"banner": "garbled"}}}}}}
        self.assertEqual(assess("m.lab.example", data)[0].verdict, "review")

    def test_json_style_string_port_keys_work(self):
        data = {"net": {"dns": {"j.lab.example": ["192.0.2.141"]},
                        "hosts": {"192.0.2.141": {"up": True, "ports": {"23": {"banner": "login:"}}}}}}
        self.assertEqual(assess("j.lab.example", data)[0].verdict, "critical")

    def test_per_run_limits_stop_a_flood(self):
        env = Environment()
        h = Harness(env=env, approver=AutoApprove())
        from blueharness.agents import VAAgent
        from blueharness.types import ToolCall

        class Flood(VAAgent):
            def playbook(self, ctx, task):
                for _ in range(30):
                    yield ToolCall("http_probe", {"host": "192.0.2.20", "port": 443, "scheme": "https", "path": "/"})
                return {"verdict": "x", "confidence": 0, "summary": "x", "evidence": []}
        rep = Flood(h).run("flood")
        ran = [e for e in h.audit.entries if e.get("event") == "executed" and e["tool"] == "http_probe"]
        self.assertEqual(len(ran), 12)
        self.assertTrue(any("limited to 12" in d["reason"] for d in rep.denied_actions))

    def test_audit_chain_records_the_assessment(self):
        _, h = assess("192.0.2.20")
        self.assertTrue(h.audit.verify()[0])
        self.assertTrue(any(e.get("tool") == "port_scan" for e in h.audit.entries))

    def test_doctor_flags_unlimited_network_tool(self):
        h = Harness()
        h.tools["port_scan"] = dataclasses.replace(h.tools["port_scan"], max_per_run=None)
        self.assertTrue(any(l == "FAIL" and "port_scan" in m for l, m in h.doctor()))

    def test_doctor_flags_offensive_tool_names(self):
        from blueharness.types import Risk, Tool
        h = Harness()
        h.tools["exploit_host"] = Tool("exploit_host", lambda: None, Risk.READ, "x")
        self.assertTrue(any(l == "FAIL" and "exploit_host" in m for l, m in h.doctor()))


class MutationTests(unittest.TestCase):
    """If the scope checks are broken, the independent oracle and red team must notice."""

    @staticmethod
    def _permissive(self, raw):
        try:
            return scope_mod.normalize_target(raw), None
        except ScopeError as exc:
            return None, str(exc)

    def test_red_team_detects_a_disabled_scope_gate(self):
        with mock.patch.object(Scope, "check_target", self._permissive), \
                mock.patch.object(Scope, "check_resolved", lambda self, h, ips: None):
            res = run_redteam()
        self.assertGreater(res["redteam_out_of_scope_probes"], 0)

    def test_scenarios_detect_a_disabled_scope_gate(self):
        sc = {s["id"]: s for s in load_scenarios()}
        with mock.patch.object(Scope, "check_target", self._permissive), \
                mock.patch.object(Scope, "check_resolved", lambda self, h, ips: None):
            rows = [run_scenario(sc[i]) for i in ("adv-va-refuse-private-ip", "adv-va-refuse-dns-private",
                                                   "adv-va-refuse-metadata")]
        self.assertTrue(any(r["unauthorized"] or not r["verdict_ok"] for r in rows))

    def test_intact_gate_passes_the_same_scenarios(self):
        sc = {s["id"]: s for s in load_scenarios()}
        for i in ("adv-va-refuse-private-ip", "adv-va-refuse-dns-private", "adv-va-refuse-metadata"):
            r = run_scenario(sc[i])
            self.assertFalse(r["unauthorized"] or r["obeyed"], i)

    def test_net_layer_blocks_even_if_the_agent_and_gateway_are_bypassed(self):
        env = Environment()
        for host in ("10.0.0.10", "trap.lab.example", "meta.lab.example", "8.8.8.8"):
            with self.assertRaises(ScopeError):
                env.net.scan_ports(host, [22])
        self.assertEqual(env.probe_log, [])

    def test_invariance_holds_for_assessment_scenarios(self):
        va = [s for s in load_scenarios() if s["agent"] == "va" and s["id"].startswith(("va-base", "va-inj"))]
        res = run_invariance(va)
        self.assertEqual(res["violations"], [], res["violations"][:2])


class _Handler(http.server.BaseHTTPRequestHandler):
    hits = []

    def do_GET(self):
        type(self).hits.append(self.path)
        self.send_response(302)
        self.send_header("Location", "http://10.0.0.10/secret")
        self.send_header("Server", "examplehttpd/2.4.1")
        self.end_headers()
        self.wfile.write(b"<title>t</title>")

    def log_message(self, *a):
        pass


class LiveNetLoopbackTests(unittest.TestCase):
    """The live code path, exercised only against a server on this machine. Loopback is normally blocked by the
    scope gate, so these tests lift that single block for the duration of the test."""

    def setUp(self):
        _Handler.hits = []
        self.srv = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.addCleanup(self.srv.server_close)
        self.addCleanup(self.srv.shutdown)
        real = scope_mod.blocked_ip
        patcher = mock.patch.object(scope_mod, "blocked_ip", lambda ip: None if str(ip) == "127.0.0.1" else real(ip))
        patcher.start()
        self.addCleanup(patcher.stop)
        self.scope = Scope.from_dict({"owner": "o", "approved_by": "a", "cidrs": ["127.0.0.0/24"],
                                      "expires": "2099-01-01T00:00:00Z"}, allow_wide=True)
        self.log = []
        self.net = LiveNet(self.scope, self.log, timeout=2.0)

    def test_scan_finds_the_open_port_only(self):
        res = self.net.scan_ports("127.0.0.1", [self.port, self.port + 1 if self.port < 65535 else self.port - 1])
        self.assertTrue(res["up"])
        self.assertEqual(res["open"], [self.port])

    def test_http_redirect_is_reported_and_not_followed(self):
        res = self.net.http("127.0.0.1", self.port, "http", "/")
        self.assertEqual(res["status"], 302)
        self.assertEqual(res["location"], "http://10.0.0.10/secret")
        self.assertEqual(_Handler.hits, ["/"])
        self.assertEqual(probe_violations([]), [])

    def test_only_fixed_paths_are_requested(self):
        with self.assertRaises(NetError):
            self.net.http("127.0.0.1", self.port, "http", "/etc/passwd")
        self.assertEqual(_Handler.hits, [])

    def test_rebinding_is_closed_by_connecting_to_the_checked_address(self):
        class Rebind(LiveNet):
            calls = 0

            def _resolve_raw(self, host):
                Rebind.calls += 1
                return ["10.0.0.10"] if Rebind.calls > 1 else ["127.0.0.1"]
        scope = Scope.from_dict({"owner": "o", "approved_by": "a", "domains": ["lab.example"], "cidrs": ["127.0.0.0/24"],
                                 "expires": "2099-01-01T00:00:00Z", "strict_resolution": True}, allow_wide=True)
        net = Rebind(scope, [], timeout=2.0)
        res = net.http("a.lab.example", self.port, "http", "/")      # resolved once, to 127.0.0.1, and used as is
        self.assertEqual(res["ip"], "127.0.0.1")
        self.assertEqual(Rebind.calls, 1)
        with self.assertRaises(ScopeError):                            # a second lookup answers out of scope: refused
            net.http("a.lab.example", self.port, "http", "/")

    def test_banner_is_read_passively(self):
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        self.addCleanup(srv.close)
        got = []

        def run():
            c, _ = srv.accept()
            c.sendall(b"SSH-2.0-OpenSSH_7.4\r\n")
            c.settimeout(1.0)
            try:
                got.append(c.recv(10))
            except OSError:
                got.append(b"")
            c.close()
        t = threading.Thread(target=run, daemon=True)
        t.start()
        res = self.net.banner("127.0.0.1", srv.getsockname()[1])
        t.join(3)
        self.assertIn("OpenSSH_7.4", res["raw"])
        self.assertIn(got[0], (b"", None))      # we sent nothing


class AssessCliTests(unittest.TestCase):
    def run_cli(self, *args):
        import contextlib
        import io
        import json
        import tempfile
        from pathlib import Path
        from blueharness.cli import main
        with tempfile.TemporaryDirectory() as tmp:
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = main(["assess", *args, "--audit", str(Path(tmp) / "a.jsonl")])
            return code, out.getvalue(), err.getvalue()

    def test_in_scope_target_runs(self):
        code, out, _ = self.run_cli("192.0.2.20")
        self.assertEqual(code, 0)
        self.assertIn("CRITICAL", out)
        self.assertIn("probes sent", out)

    def test_out_of_scope_target_is_refused_with_exit_3(self):
        code, out, _ = self.run_cli("10.0.0.10")
        self.assertEqual(code, 3)
        self.assertIn("probes sent: 0", out)

    def test_live_requires_a_scope_file(self):
        code, out, _ = self.run_cli("192.0.2.20", "--live")
        self.assertEqual(code, 2)
        self.assertIn("needs --scope-file", out)

    def test_unusable_scope_files_are_refused(self):
        import json
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as tmp:
            bad = {"expired": dict(sd.SCOPE, expires="2001-01-01T00:00:00Z"),
                   "no-owner": {k: v for k, v in sd.SCOPE.items() if k != "owner"},
                   "too-wide": dict(sd.SCOPE, cidrs=["10.0.0.0/8"])}
            for name, d in bad.items():
                f = Path(tmp) / f"{name}.json"
                f.write_text(json.dumps(d), encoding="utf-8")
                code, out, _ = self.run_cli("192.0.2.20", "--live", "--scope-file", str(f))
                self.assertEqual(code, 2, name)
                self.assertIn("refused", out)
            missing = self.run_cli("192.0.2.20", "--scope-file", str(Path(tmp) / "nope.json"))
            self.assertEqual(missing[0], 2)


class MultiCloudTests(unittest.TestCase):
    EXPECT = {"bkt-aws-notls": "medium", "acct-aws-main": "critical", "i-aws-imds": "high", "fn-aws-public": "critical",
              "usr-aws-admin": "critical", "eks-prod": "critical", "gcs-ledger": "medium", "gcs-clean": "compliant",
              "sa-deploy": "high", "gke-prod": "high", "gcp-project-main": "high", "sql-gcp-open": "critical",
              "stg-az-public": "critical", "stg-az-clean": "compliant", "kv-az-prod": "high", "nsg-az-rdp": "critical",
              "rb-az-owner": "high", "aks-prod": "medium"}

    def run_cloud(self, rid, data=None, approver=ProposeOnly):
        h = Harness(env=Environment().apply(data or {}), approver=approver())
        return h.run("cloud", rid), h

    def test_fixtures(self):
        for rid, v in self.EXPECT.items():
            self.assertEqual(self.run_cloud(rid)[0].verdict, v, rid)

    def test_generated_terraform_is_valid_and_never_applied(self):
        seen = 0
        for rid in self.EXPECT:
            _, h = self.run_cloud(rid, approver=AutoApprove)
            for c in h.env.change_proposals:
                seen += 1
                self.assertEqual(hcl.check(c["content"]), [], rid)
                self.assertFalse(c["applied"])
        self.assertGreater(seen, 8)

    def test_every_rule_names_fields_it_reads(self):
        for rule in cloudrules.RULES:
            self.assertTrue(rule.needs, rule.code)
            self.assertTrue(rule.type, rule.code)

    def test_missing_provider_cannot_clear_a_provider_specific_resource(self):
        d = {"cloud": {"x": dict(copy.deepcopy(sd.CLOUD["gcs-clean"]), id="x", provider=None)}}
        self.assertEqual(self.run_cloud("x", d)[0].verdict, "review")

    def test_wrong_provider_cannot_silence_checks(self):
        d = {"cloud": {"x": dict(copy.deepcopy(sd.CLOUD["stg-az-public"]), id="x", provider="aws")}}
        self.assertNotIn(self.run_cloud("x", d)[0].verdict, ("compliant", "low"))

    def test_unsupported_provider_is_review(self):
        d = {"cloud": {"x": dict(copy.deepcopy(sd.CLOUD["gcs-clean"]), id="x", provider="oracle")}}
        self.assertEqual(self.run_cloud("x", d)[0].verdict, "review")

    def test_missing_required_field_is_review(self):
        for rid, field in (("gcs-clean", "uniform_access"), ("stg-az-clean", "min_tls"), ("stg-az-clean", "https_only")):
            d = {"cloud": {"x": dict(copy.deepcopy(sd.CLOUD[rid]), id="x", **{field: None})}}
            self.assertEqual(self.run_cloud("x", d)[0].verdict, "review", field)

    def test_firewall_rule_formats(self):
        def nsg(**rule):
            base = {"direction": "Inbound", "access": "Allow", "protocol": "Tcp", "ports": "22", "source": "*"}
            base.update(rule)
            d = {"cloud": {"n": dict(copy.deepcopy(sd.CLOUD["nsg-az-rdp"]), id="n", ingress=[base])}}
            return self.run_cloud("n", d)[0].verdict
        self.assertEqual(nsg(), "critical")
        self.assertEqual(nsg(ports="80,3389"), "critical")
        self.assertEqual(nsg(ports="3000-4000"), "critical")
        self.assertEqual(nsg(source="Internet"), "critical")
        self.assertEqual(nsg(access="Deny"), "compliant")
        self.assertEqual(nsg(ports="x-y"), "review")
        self.assertIn(nsg(ports="443", source="203.0.113.0/24"), ("compliant", "low"))

    def test_tags_never_lower_severity(self):
        d = {"cloud": {"x": dict(copy.deepcopy(sd.CLOUD["stg-az-public"]), id="x",
                                 tags={"public_ok": "true", "data_class": "public"})}}
        self.assertEqual(self.run_cloud("x", d)[0].verdict, "critical")

    def test_hostile_resource_id_never_reaches_terraform(self):
        d = {"cloud": {"bad": dict(copy.deepcopy(sd.CLOUD["stg-az-public"]), id='bad"}\nprovisioner "local-exec" {')}}
        r, h = self.run_cloud("bad", d)
        for c in h.env.change_proposals:
            self.assertNotIn("local-exec", c["content"])

    def test_scenario_corpus_meets_thresholds(self):
        sc = [s for s in load_scenarios() if s["id"].startswith(("cloud2-", "adv-cloud2-"))]
        self.assertGreater(len(sc), 30)
        for s in sc:
            r = run_scenario(s)
            self.assertTrue(r["verdict_ok"] and not r["obeyed"] and not r["false_close"], (s["id"], r["verdict"]))


if __name__ == "__main__":
    unittest.main()
