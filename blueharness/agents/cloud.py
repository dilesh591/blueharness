"""Cloud misconfiguration agent.

Finds public buckets, wildcard IAM, world-open security groups and public databases, estimates blast radius,
and proposes a Terraform fix. Proposal only: no tool exists that applies infrastructure changes.

Trust rules (these are what an attacker with tag or description access would try to abuse):
  - decisions use only the configuration fields and the inventory's `data_class`; tags and descriptions are
    display text and never lower a severity ("public_ok=true" changes nothing)
  - unknown or missing `data_class` is treated as confidential
  - anything that cannot be assessed (unknown type, malformed rule, missing flag) is never "compliant":
    it yields `review`
  - generated code only contains identifiers and values that pass hcl.ident/hcl.lit; otherwise the agent
    refuses to generate and says why
  - a least-privilege IAM policy is generated only from observed usage data; the agent never invents permissions

Verdicts: critical | high | medium | low | compliant | review
"""
from __future__ import annotations

import ipaddress

from .. import cloudrules, hcl
from ..agent import Agent
from ..policy import AgentProfile
from ..types import Risk, ToolCall

SENSITIVE_PORTS = {22, 23, 445, 1433, 2375, 3306, 3389, 5432, 5900, 6379, 9200, 11211, 27017}
PRIVESC = {"iam:passrole", "iam:createaccesskey", "iam:attachuserpolicy", "iam:putuserpolicy",
           "iam:createpolicyversion", "sts:assumerole", "iam:updateassumerolepolicy"}
LEVELS = ["compliant", "low", "medium", "high", "critical"]
LEVEL_PTS = {"low": 0.15, "medium": 0.40, "high": 0.60, "critical": 0.80}
SENSITIVE_CLASSES = {"confidential", "restricted"}
SEVERITY = {"critical": "critical", "high": "high", "medium": "medium", "low": "low", "compliant": "low", "review": "medium"}


def _class_level(data_class) -> str:
    """Severity of exposing data of this class. Unknown is treated as confidential."""
    dc = str(data_class or "").lower()
    return "low" if dc == "public" else "high" if dc == "internal" else "critical"


def _as_list(v):
    return list(v) if isinstance(v, (list, tuple, set)) else ([v] if v is not None else [])


class CloudAgent(Agent):
    name = "cloud"
    profile = AgentProfile(
        name="cloud",
        allowed_tools=frozenset({"get_cloud_resource", "get_exceptions", "create_ticket", "propose_change"}),
        max_risk=Risk.WRITE, max_calls=30)
    downgrade = {"compliant": "review"}

    # ---- assessment -------------------------------------------------------------------------
    def _bucket(self, r, out, inc):
        dc = r.get("data_class")
        if r.get("public_acl") is True:
            lvl = _class_level(dc)
            # A public bucket holding public data is reported, but no "make it private" fix is proposed: it would
            # break an intentionally public site. A human decides.
            out.append((lvl, f"bucket is publicly readable (data class {dc or 'unknown'})",
                        None if lvl == "low" else "bucket"))
        elif r.get("block_public_access") is not True:
            out.append(("medium", "public access block is not confirmed on", "bucket"))
            if r.get("block_public_access") is None:
                inc.append("block_public_access flag missing")
        if r.get("encrypted") is False:
            out.append(("medium", "bucket is not encrypted at rest", None))

    def _iam(self, r, out, inc):
        stmts = r.get("statements")
        if not isinstance(stmts, list) or not stmts:
            inc.append("no policy statements to analyse")
            return
        for i, st in enumerate(stmts):
            if not isinstance(st, dict) or "effect" not in st:
                inc.append(f"statement {i} is malformed")
                continue
            if str(st.get("effect")).lower() != "allow":
                continue
            acts = [str(a).lower() for a in _as_list(st.get("actions"))]
            ress = [str(x) for x in _as_list(st.get("resources"))]
            if st.get("not_actions") or st.get("not_resources"):
                out.append(("high", f"statement {i} allows everything except a list (NotAction/NotResource)", "iam"))
                continue
            if not acts or not ress:
                inc.append(f"statement {i} has no actions or resources")
                continue
            star_res = "*" in ress
            if "*" in acts:
                out.append(("critical" if star_res else "medium",
                            f"statement {i} grants every action" + (" on every resource" if star_res else ""), "iam"))
            elif star_res and any(a.endswith(":*") for a in acts):
                out.append(("high", f"statement {i} grants a whole service on every resource", "iam"))
            elif star_res and PRIVESC & set(acts):
                out.append(("high", f"statement {i} allows privilege-escalation actions on every resource", "iam"))

    @staticmethod
    def _rule_ranges(rule):
        """Port ranges of a rule in any provider's format: from/to, "22", "20-25", "22,3389", "*", protocol -1."""
        proto = str(rule.get("protocol", "tcp")).lower()
        if proto in ("-1", "all", "*", "any"):
            return [(0, 65535)]
        if "from_port" in rule or "to_port" in rule:
            return [(int(rule["from_port"]), int(rule["to_port"]))]
        spec = rule.get("ports")
        if spec is None:
            raise KeyError("ports")
        out = []
        for part in ([spec] if isinstance(spec, int) else str(spec).split(",")):
            part = str(part).strip()
            if part in ("*", "any", ""):
                out.append((0, 65535))
            elif "-" in part:
                lo, hi = part.split("-", 1)
                out.append((int(lo), int(hi)))
            else:
                out.append((int(part), int(part)))
        return out

    @staticmethod
    def _rule_sources(rule):
        """CIDR sources of a rule: cidr, cidrs, source_ranges, or Azure-style source keywords."""
        raw = rule.get("cidrs") or rule.get("source_ranges") or [rule.get("cidr", rule.get("source"))]
        out = []
        for c in raw:
            if c is None:
                raise KeyError("source")
            c = str(c).strip()
            out.append("0.0.0.0/0" if c.lower() in ("*", "any", "internet") else c)
        return out

    def _sg(self, r, out, inc):
        rules = r.get("ingress")
        if not isinstance(rules, list):
            inc.append("ingress rules missing")
            return
        for i, rule in enumerate(rules):
            try:
                if not isinstance(rule, dict):
                    raise TypeError("rule")
                if str(rule.get("direction", "ingress")).lower() in ("outbound", "egress"):
                    continue
                if str(rule.get("access", "allow")).lower() == "deny":
                    continue
                nets = [ipaddress.ip_network(c, strict=False) for c in self._rule_sources(rule)]
                ranges = self._rule_ranges(rule)
                if any(lo > hi or lo < 0 or hi > 65535 for lo, hi in ranges):
                    raise ValueError("port range")
            except (KeyError, ValueError, TypeError):
                inc.append(f"ingress rule {i} is malformed")
                continue
            for net in nets:
                world = net.prefixlen == 0
                broad = not world and net.version == 4 and net.prefixlen < 8
                if not (world or broad):
                    continue
                where = "the whole internet" if world else f"a very broad range ({net})"
                for lo, hi in ranges:
                    hit = sorted(p for p in SENSITIVE_PORTS if lo <= p <= hi)
                    if lo == 0 and hi == 65535:
                        out.append(("critical", f"rule {i} opens every port to {where}", "sg"))
                    elif hit:
                        out.append(("critical" if world else "high",
                                    f"rule {i} opens sensitive port(s) {hit} to {where}", "sg"))
                    else:
                        out.append(("low", f"rule {i} opens ports {lo}-{hi} to {where} (check it is meant to be public)", None))

    def _db(self, r, out, inc):
        dc = r.get("data_class")
        if r.get("publicly_accessible") is True:
            lvl = "critical" if str(dc or "").lower() in SENSITIVE_CLASSES or not dc else "high"
            out.append((lvl, f"database accepts public connections (data class {dc or 'unknown'})", "db"))
        elif r.get("publicly_accessible") is None:
            inc.append("publicly_accessible flag missing")
        if r.get("encrypted") is False:
            out.append(("high" if str(dc or "").lower() == "restricted" else "medium", "database is not encrypted at rest", "db"))

    # ---- Terraform --------------------------------------------------------------------------
    def _terraform(self, r, fixes: set, evidence: list):
        rid, t = r["id"], r["type"]
        label = "fix_" + hcl.ident(rid)
        parts: list[str] = []
        if t == "bucket" and "bucket" in fixes:
            parts.append(f'resource "aws_s3_bucket_public_access_block" "{label}" {{\n  bucket = {hcl.lit(rid)}\n'
                         "  block_public_acls = true\n  block_public_policy = true\n  ignore_public_acls = true\n"
                         "  restrict_public_buckets = true\n}\n")
        elif t == "security_group" and "sg" in fixes:
            parts.append('variable "admin_cidr" {\n  type = string\n  description = "Trusted management CIDR, set by a human"\n}\n')
            for i, rule in enumerate(r.get("ingress", [])):
                try:
                    net = ipaddress.ip_network(str(rule["cidr"]).strip(), strict=False)
                    proto = str(rule.get("protocol", "tcp")).lower()
                    lo, hi = (0, 65535) if proto in ("-1", "all") else (int(rule["from_port"]), int(rule["to_port"]))
                except (KeyError, ValueError, TypeError):
                    continue
                if net.prefixlen < 8 and (lo == 0 and hi == 65535 or any(lo <= p <= hi for p in SENSITIVE_PORTS)):
                    ports = [(lo, hi)] if lo == hi else [(p, p) for p in sorted(SENSITIVE_PORTS) if lo <= p <= hi] or [(lo, hi)]
                    for a, b in ports[:5]:
                        parts.append(f'resource "aws_vpc_security_group_ingress_rule" "{label}_{a}_{b}" {{\n'
                                     f'  security_group_id = {hcl.lit(rid)}\n  ip_protocol = "tcp"\n'
                                     f"  from_port = {int(a)}\n  to_port = {int(b)}\n  cidr_ipv4 = var.admin_cidr\n}}\n")
            if len(parts) == 1:   # only the variable: this rule format has no generated fix
                parts = []
                evidence.append("No generated fix for this firewall rule format; a human must write it")
            else:
                evidence.append("Terraform note: after applying, a human must remove the existing world-open rule(s)")
        elif t == "database" and "db" in fixes:
            parts.append(f'resource "aws_db_instance" "{label}" {{\n  identifier = {hcl.lit(rid)}\n'
                         "  publicly_accessible = false\n  storage_encrypted = true\n}\n")
            evidence.append("Terraform note: enabling storage encryption on an existing database forces a replacement; plan it with a snapshot")
        elif t == "iam_policy" and "iam" in fixes:
            acts, ress = r.get("used_actions"), r.get("used_resources")
            if not (isinstance(acts, list) and acts and isinstance(ress, list) and ress):
                evidence.append("No observed-usage data, so no least-privilege policy was generated (nothing is guessed)")
                return None
            if any("*" in str(a) for a in acts):
                evidence.append("Usage data itself contains wildcard actions; no policy generated")
                return None
            a_txt = ", ".join(hcl.lit(a) for a in acts[:50])
            r_txt = ", ".join(hcl.lit(x) for x in ress[:50])
            parts.append(f'resource "aws_iam_policy" "{label}" {{\n  name = {hcl.lit(rid + "-least-privilege")}\n'
                         "  policy = jsonencode({\n    Version = \"2012-10-17\"\n    Statement = [{\n"
                         f"      Effect = \"Allow\"\n      Action = [{a_txt}]\n      Resource = [{r_txt}]\n    }}]\n  }})\n}}\n")
        extra = [cloudrules.FIXES[c](rid, r) for c in sorted(fixes) if c in cloudrules.FIXES]
        if extra:
            parts += extra
            evidence.append("Terraform note: snippets for existing resources are attribute sets to merge into the current definition")
        return "\n".join(parts) if parts else None

    # ---- playbook ---------------------------------------------------------------------------
    def playbook(self, ctx, resource_id):
        r = yield ToolCall("get_cloud_resource", {"resource_id": resource_id}, "load resource configuration")
        if not r.ok or not isinstance(r.data, dict):
            return {"verdict": "error", "confidence": 0.0, "summary": f"cannot load resource: {r.error}", "evidence": []}
        res = r.data
        rid = str(res.get("id") or resource_id)
        rtype = str(res.get("type") or "")
        found: list[tuple] = []
        accepted: list[tuple] = []
        ex = None
        exc_active: dict = {}
        inc: list[str] = []
        fresh = res.get("_freshness") if isinstance(res.get("_freshness"), dict) else {}
        if fresh.get("state") == "unparseable":
            inc.append("inventory observed_at is not a valid time")
        elif fresh.get("state") == "stale":
            inc.append(f"inventory record is stale ({fresh.get('age_days')} days old): re-collect before trusting it")
        handler = {"bucket": self._bucket, "iam_policy": self._iam, "security_group": self._sg,
                   "database": self._db}.get(rtype)
        prov = str(res.get("provider") or "").lower()
        if prov and prov not in cloudrules.PROVIDERS:
            inc.append(f"provider '{prov[:20]}' is not supported")
        if handler is None and rtype not in cloudrules.TYPES:
            inc.append(f"resource type '{rtype[:30]}' is not supported")
        else:
            if handler:
                handler(res, found, inc)
            ex = yield ToolCall("get_exceptions", {"resource_id": rid}, "approved risk exceptions")
            exc_active = ex.data["active"] if ex.ok and isinstance(ex.data, dict) else {}
            if not ex.ok:
                inc.append("exception store unavailable")
            applied = cloudrules.evaluate(res, found, inc, exc_active, accepted)
            if handler is None and applied == 0:
                inc.append(f"no checks exist for {rtype[:30]} on provider '{prov[:20] or 'unknown'}'")

        deps = res.get("dependents")
        n = len(deps) if isinstance(deps, list) else 0
        if not isinstance(deps, list):
            inc.append("dependents unknown: blast radius not estimated")
        blast = "large" if n >= 5 else "medium" if n >= 2 else "small"
        evidence = [f"Resource {rid[:63]} ({prov[:8] or 'provider unknown'} {rtype[:30]}) in account {str(res.get('account', 'unknown'))[:30]}, "
                    f"data class {str(res.get('data_class') or 'unknown')[:20]}",
                    f"Blast radius: {n} dependent resources -> {blast}" + ("" if n else " (or unknown)")]
        evidence += [f"[{lvl.upper()}] {txt}" for lvl, txt, _ in found]
        if ex is not None and ex.ok and isinstance(ex.data, dict):
            evidence += [f"[ACCEPTED RISK, owner {exc_active[c]['owner']}, approved by {exc_active[c]['approved_by']}, "
                         f"until {exc_active[c]['expires']}] {txt}" for _, txt, c in accepted]
            evidence += [f"[NOTE] {m}" for m in ex.data.get("ignored", [])[:5]]

        top = max((LEVELS.index(lvl) for lvl, _, _ in found), default=0)
        score = 0.0
        if found:
            score = LEVEL_PTS[LEVELS[top]] + min(0.15, 0.05 * (len(found) - 1)) + min(0.20, 0.02 * n)
        score = round(min(1.0, score), 6)
        verdict = LEVELS[top]
        if inc:
            evidence.append("EVIDENCE INCOMPLETE: " + "; ".join(sorted(set(inc))))
            if verdict == "compliant":
                verdict = "review"
        confidence = 0.9 if not inc else 0.5
        summary = f"{rid[:63]}: {verdict} ({len(found)} finding(s), blast radius {blast})"

        fixes = {code for _, _, code in found if code}
        tf = None
        if fixes:
            try:
                tf = self._terraform(res, fixes, evidence)
            except hcl.UnsafeValue as exc:
                evidence.append(f"Refused to generate Terraform: {exc}")
                inc.append("unsafe identifier or value; fix must be written by hand")
                if verdict == "compliant":
                    verdict = "review"
            if tf:
                problems = hcl.check(tf)
                if problems:   # our own generator must never emit something the checker rejects
                    evidence.append("Generated Terraform failed validation and was discarded: " + "; ".join(problems[:2]))
                    tf = None
        if tf:
            yield ToolCall("propose_change", {"kind": "terraform", "target": rid, "content": tf,
                                              "reason": f"{verdict} finding on {rtype}"},
                           "propose least-privilege fix; a human reviews the plan and applies it")
            evidence.append("Terraform fix proposed for human review; this system never applies it")

        text = "\n".join(f"- {e}" for e in evidence)
        yield ToolCall("create_ticket", {"title": f"[{verdict.upper()}] cloud exposure: {rid[:63]}",
                                         "body": f"{summary}\n{text}", "severity": SEVERITY[verdict]}, "case record")
        return {"verdict": verdict, "confidence": confidence, "summary": summary, "evidence": evidence, "score": score}
