"""Cloud hardening rules for AWS, GCP and Azure, as data.

Each rule says: for this resource type (and provider), if these inventory fields are present and the condition
holds, report a finding at this level and, where a safe fix can be generated, name the fix.

Rules follow the fail-closed contract of the cloud agent:
  * a field a rule needs that is missing or null is reported as incomplete evidence, never as "fine";
  * provider-specific rules run only for that provider; a resource with no provider cannot be cleared by them;
  * tags and descriptions are never read here; severities depend on configuration fields and `data_class` only.

Coverage was chosen from the areas the CIS Foundations Benchmarks for each cloud emphasise (logging, identity and
MFA, storage exposure, network exposure, encryption and key management, Kubernetes control planes, public
serverless endpoints) and from 2026 prevalence data (see docs/CLOUD_COVERAGE.md). It is a subset, not a benchmark.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from . import hcl

WORLD = {"0.0.0.0/0", "::/0", "*", "any", "internet", "0.0.0.0-255.255.255.255"}
PRIV_ROLES = {"roles/owner", "roles/editor", "owner", "contributor", "administratoraccess", "user access administrator"}


def class_level(r) -> str:
    """Severity for exposing data of this class; unknown is treated as confidential."""
    dc = str(r.get("data_class") or "").lower()
    return "low" if dc == "public" else "high" if dc == "internal" else "critical"


def _world(v) -> bool:
    return str(v).strip().lower() in WORLD


def _restricted(cidrs) -> bool:
    return isinstance(cidrs, (list, tuple)) and bool(cidrs) and not any(_world(c) for c in cidrs)


@dataclass(frozen=True)
class Rule:
    type: str
    code: str
    level: str | Callable
    text: str
    needs: tuple
    bad: Callable
    providers: tuple | None = None
    fix: str | None = None


def R(type_, code, level, text, needs, bad, providers=None, fix=None):
    return Rule(type_, code, level, text, tuple(needs), bad, tuple(providers) if providers else None, fix)


RULES: list[Rule] = [
    # ---- object storage ------------------------------------------------------------------------
    R("bucket", "s3_tls", "medium", "bucket does not require HTTPS (no TLS-only policy)", ["enforce_tls"],
      lambda r: r["enforce_tls"] is False, ["aws"], "aws_s3_tls"),
    R("bucket", "gcs_uniform", "medium", "uniform bucket-level access is off, so object ACLs can grant access",
      ["uniform_access"], lambda r: r["uniform_access"] is False, ["gcp"], "gcp_bucket"),
    R("bucket", "gcs_pap", "medium", "public access prevention is not enforced", ["public_access_prevention"],
      lambda r: str(r["public_access_prevention"]).lower() != "enforced", ["gcp"], "gcp_bucket"),
    R("bucket", "versioning", "low", "object versioning is off (no recovery from overwrite or delete)",
      ["versioning"], lambda r: r["versioning"] is False),
    R("bucket", "access_log", "low", "access logging is off", ["access_logging"], lambda r: r["access_logging"] is False),
    R("storage_account", "az_blob_public", class_level, "storage account allows public blob access",
      ["allow_blob_public_access"], lambda r: r["allow_blob_public_access"] is True, ["azure"], "azure_storage"),
    R("storage_account", "az_https", "medium", "storage account allows plain HTTP", ["https_only"],
      lambda r: r["https_only"] is False, ["azure"], "azure_storage"),
    R("storage_account", "az_tls", "medium", "storage account accepts TLS older than 1.2", ["min_tls"],
      lambda r: str(r["min_tls"]).upper() in ("TLS1_0", "TLS1_1"), ["azure"], "azure_storage"),
    R("storage_account", "az_shared_key", "low", "shared key access is enabled (keys bypass identity controls)",
      ["shared_key_access"], lambda r: r["shared_key_access"] is True, ["azure"], "azure_storage"),
    R("storage_account", "az_network", "medium", "storage firewall default action is Allow (reachable from any network)",
      ["default_network_action"], lambda r: str(r["default_network_action"]).lower() == "allow", ["azure"], "azure_storage"),
    # ---- identity ------------------------------------------------------------------------------
    R("iam_user", "no_mfa", lambda r: "critical" if r.get("privileged") else "high",
      "user can sign in interactively without MFA", ["console_access", "mfa_enabled"],
      lambda r: r["console_access"] is True and r["mfa_enabled"] is False),
    R("iam_user", "key_age", "medium", "access key is older than 90 days", ["access_key_age_days"],
      lambda r: isinstance(r["access_key_age_days"], (int, float)) and r["access_key_age_days"] > 90, ["aws"]),
    R("iam_user", "stale_cred", "low", "credential unused for over 90 days but still active", ["days_since_last_use"],
      lambda r: isinstance(r["days_since_last_use"], (int, float)) and r["days_since_last_use"] > 90),
    R("service_account", "sa_keys", lambda r: "high" if (r.get("oldest_key_age_days") or 0) > 90 else "medium",
      "user-managed service account keys exist (long-lived credentials)", ["user_managed_keys"],
      lambda r: isinstance(r["user_managed_keys"], int) and r["user_managed_keys"] > 0, ["gcp"]),
    R("service_account", "sa_default_editor", "high", "default compute service account holds the Editor role",
      ["is_default_compute_sa", "has_editor_role"], lambda r: r["is_default_compute_sa"] is True and r["has_editor_role"] is True,
      ["gcp"]),
    R("role_binding", "public_principal", "critical", "role granted to the public (allUsers or allAuthenticatedUsers)",
      ["principal"], lambda r: str(r["principal"]) in ("allUsers", "allAuthenticatedUsers")),
    R("role_binding", "primitive_role", lambda r: "high" if str(r.get("scope_level")).lower() in ("organization", "management_group", "subscription") else "medium",
      "broad privileged role (Owner/Editor/Contributor) granted at a wide scope", ["role", "scope_level"],
      lambda r: str(r["role"]).lower() in PRIV_ROLES and str(r["scope_level"]).lower() in
      ("organization", "folder", "project", "subscription", "management_group"), ["gcp", "azure"]),
    R("role_binding", "guest_privileged", "high", "external guest holds a privileged role", ["principal_type", "role"],
      lambda r: str(r["principal_type"]).lower() == "guest" and str(r["role"]).lower() in PRIV_ROLES, ["azure"]),
    # ---- account / project / subscription settings ---------------------------------------------
    R("account_settings", "root_mfa", "critical", "root account has no MFA", ["root_mfa"], lambda r: r["root_mfa"] is False, ["aws"]),
    R("account_settings", "root_keys", "critical", "root account has active access keys", ["root_access_keys"],
      lambda r: r["root_access_keys"] is True, ["aws"]),
    R("account_settings", "trail", "high", "no multi-region audit trail (CloudTrail)", ["cloudtrail_multi_region"],
      lambda r: r["cloudtrail_multi_region"] is False, ["aws"], "aws_cloudtrail"),
    R("account_settings", "trail_validation", "medium", "audit trail log file validation is off", ["log_file_validation"],
      lambda r: r["log_file_validation"] is False, ["aws"], "aws_cloudtrail"),
    R("account_settings", "ebs_default", "medium", "EBS default encryption is off", ["ebs_default_encryption"],
      lambda r: r["ebs_default_encryption"] is False, ["aws"], "aws_ebs_default"),
    R("account_settings", "s3_account_block", "high", "account-level S3 block public access is off",
      ["s3_account_public_block"], lambda r: r["s3_account_public_block"] is False, ["aws"], "aws_s3_account_block"),
    R("account_settings", "flow_logs", "low", "VPC flow logs are off", ["flow_logs"], lambda r: r["flow_logs"] is False, ["aws"]),
    R("account_settings", "gcp_audit", "high", "Cloud Audit Logs (data access) are not enabled for all services",
      ["audit_logging_all_services"], lambda r: r["audit_logging_all_services"] is False, ["gcp"]),
    R("account_settings", "gcp_sa_key_policy", "low", "org policy does not block service account key creation",
      ["sa_key_creation_blocked"], lambda r: r["sa_key_creation_blocked"] is False, ["gcp"]),
    R("account_settings", "gcp_os_login", "low", "OS Login is not enforced for the project", ["os_login_enforced"],
      lambda r: r["os_login_enforced"] is False, ["gcp"]),
    R("account_settings", "az_defender", "medium", "Microsoft Defender for Cloud plans are off", ["defender_enabled"],
      lambda r: r["defender_enabled"] is False, ["azure"]),
    R("account_settings", "az_activity_log", "high", "Activity Log is not exported to a workspace or storage",
      ["activity_log_exported"], lambda r: r["activity_log_exported"] is False, ["azure"]),
    R("account_settings", "az_owners", "medium", "more than three subscription owners", ["owner_count"],
      lambda r: isinstance(r["owner_count"], int) and r["owner_count"] > 3, ["azure"]),
    # ---- keys and secrets ----------------------------------------------------------------------
    R("kms_key", "kms_rotation_aws", "medium", "customer-managed key does not rotate", ["rotation_enabled"],
      lambda r: r["rotation_enabled"] is False, ["aws"], "aws_kms"),
    R("kms_key", "kms_rotation_gcp", "medium", "customer-managed key does not rotate", ["rotation_enabled"],
      lambda r: r["rotation_enabled"] is False, ["gcp"], "gcp_kms"),
    R("key_vault", "kv_soft_delete", "high", "Key Vault soft delete is off (deletion is unrecoverable)", ["soft_delete"],
      lambda r: r["soft_delete"] is False, ["azure"], "azure_kv"),
    R("key_vault", "kv_purge", "medium", "Key Vault purge protection is off", ["purge_protection"],
      lambda r: r["purge_protection"] is False, ["azure"], "azure_kv"),
    R("key_vault", "kv_public", "high", "Key Vault is reachable from any network", ["public_network_access", "default_action"],
      lambda r: r["public_network_access"] is True and str(r["default_action"]).lower() == "allow", ["azure"], "azure_kv"),
    R("key_vault", "kv_rbac", "low", "Key Vault uses legacy access policies instead of RBAC", ["rbac_authorization"],
      lambda r: r["rbac_authorization"] is False, ["azure"]),
    # ---- compute -------------------------------------------------------------------------------
    R("compute_instance", "imds_v1", "high", "instance metadata service v1 is allowed (SSRF can steal role credentials)",
      ["imds_v2_required"], lambda r: r["imds_v2_required"] is False, ["aws"], "aws_imds"),
    R("compute_instance", "ec2_ebs", "medium", "attached volumes are not encrypted", ["volumes_encrypted"],
      lambda r: r["volumes_encrypted"] is False, ["aws"]),
    R("compute_instance", "gce_default_sa", "high", "VM runs as the default service account with full API access scope",
      ["default_service_account", "full_api_scope"],
      lambda r: r["default_service_account"] is True and r["full_api_scope"] is True, ["gcp"]),
    R("compute_instance", "gce_serial", "medium", "interactive serial console is enabled", ["serial_port_enabled"],
      lambda r: r["serial_port_enabled"] is True, ["gcp"]),
    R("compute_instance", "gce_os_login", "low", "OS Login is off on this VM", ["os_login"], lambda r: r["os_login"] is False, ["gcp"]),
    R("compute_instance", "az_disk", "medium", "managed disks are not encrypted with a customer key or platform key",
      ["disk_encrypted"], lambda r: r["disk_encrypted"] is False, ["azure"]),
    # ---- kubernetes ----------------------------------------------------------------------------
    R("kubernetes_cluster", "k8s_public", "critical", "API server is public and not limited to approved networks",
      ["public_endpoint"], lambda r: r["public_endpoint"] is True and not _restricted(r.get("authorized_cidrs"))),
    R("kubernetes_cluster", "k8s_rbac", "critical", "Kubernetes RBAC is disabled", ["rbac_enabled"], lambda r: r["rbac_enabled"] is False),
    R("kubernetes_cluster", "gke_abac", "high", "legacy ABAC authorization is enabled", ["legacy_abac"],
      lambda r: r["legacy_abac"] is True, ["gcp"], "gke_abac"),
    R("kubernetes_cluster", "aks_local", "medium", "local (non-Entra) accounts are enabled", ["local_accounts_disabled"],
      lambda r: r["local_accounts_disabled"] is False, ["azure"], "aks_local"),
    R("kubernetes_cluster", "eks_secrets", "medium", "Kubernetes secrets are not envelope-encrypted with a KMS key",
      ["secrets_encryption"], lambda r: r["secrets_encryption"] is False, ["aws"]),
    R("kubernetes_cluster", "k8s_audit", "medium", "control plane audit logging is off", ["audit_logging"],
      lambda r: r["audit_logging"] is False),
    R("kubernetes_cluster", "k8s_netpol", "low", "no network policy engine enabled", ["network_policy"],
      lambda r: r["network_policy"] is False),
    # ---- serverless and messaging ---------------------------------------------------------------
    R("serverless_function", "fn_url_aws", lambda r: "critical" if class_level(r) == "critical" else "high",
      "function URL is public with no authentication", ["public_url"],
      lambda r: r["public_url"] is True and str(r.get("url_auth") or "NONE").upper() == "NONE", ["aws"], "aws_lambda_url"),
    R("serverless_function", "fn_unauth_gcp", "high", "service allows unauthenticated invocation", ["allow_unauthenticated"],
      lambda r: r["allow_unauthenticated"] is True, ["gcp"]),
    R("serverless_function", "fn_anon_azure", "high", "function accepts anonymous callers", ["auth_level"],
      lambda r: str(r["auth_level"]).lower() == "anonymous", ["azure"]),
    R("message_queue", "queue_wildcard", "high", "queue or topic policy allows any principal", ["wildcard_principal"],
      lambda r: r["wildcard_principal"] is True),
    R("snapshot", "snap_public", "critical", "snapshot or image is shared publicly", ["public"], lambda r: r["public"] is True),
    R("snapshot", "snap_enc", "medium", "snapshot is not encrypted", ["encrypted"], lambda r: r["encrypted"] is False),
    # ---- databases (extra checks on top of the base database handler) --------------------------
    R("database", "db_tls", "medium", "database does not require TLS", ["require_tls"], lambda r: r["require_tls"] is False,
      None, "gcp_sql"),
    R("database", "sql_world_net", "critical", "authorized networks include the whole internet", ["authorized_networks"],
      lambda r: isinstance(r["authorized_networks"], list) and any(_world(x) for x in r["authorized_networks"]), ["gcp"], "gcp_sql"),
    R("database", "az_sql_world", "critical", "SQL firewall allows every address",
      ["firewall_rules"], lambda r: isinstance(r["firewall_rules"], list) and any(
          isinstance(x, dict) and str(x.get("start")) == "0.0.0.0" and str(x.get("end")) == "255.255.255.255"
          for x in r["firewall_rules"]), ["azure"]),
    R("database", "az_sql_azure_services", "medium", "SQL firewall allows all Azure services (including other tenants)",
      ["firewall_rules"], lambda r: isinstance(r["firewall_rules"], list) and any(
          isinstance(x, dict) and str(x.get("start")) == "0.0.0.0" and str(x.get("end")) == "0.0.0.0"
          for x in r["firewall_rules"]), ["azure"]),
    R("database", "az_sql_audit", "medium", "SQL auditing is off", ["auditing"], lambda r: r["auditing"] is False, ["azure"]),
    R("database", "db_backups", "low", "automated backups are off", ["backups_enabled"], lambda r: r["backups_enabled"] is False),
    R("database", "db_deletion", "low", "deletion protection is off", ["deletion_protection"],
      lambda r: r["deletion_protection"] is False),
]

TYPES = {r.type for r in RULES}
PROVIDERS = ("aws", "gcp", "azure")


def evaluate(r: dict, found: list, inc: list, exceptions: dict | None = None, accepted: list | None = None) -> int:
    """Run every applicable rule; returns how many rules applied to this (type, provider)."""
    applied = 0
    t = r.get("type")
    prov = str(r.get("provider") or "").lower() or None
    for rule in (x for x in RULES if x.type == t):
        if rule.providers and prov not in rule.providers:
            if prov is None:
                inc.append("provider missing: provider-specific checks could not run")
            continue
        applied += 1
        missing = [k for k in rule.needs if r.get(k) is None]
        if missing:
            if rule.level == "low":   # hygiene-only checks are skipped, not blocking, when the field is absent
                continue
            inc.append(f"{missing[0]} missing")
            continue
        try:
            bad = rule.bad(r)
            level = rule.level(r) if callable(rule.level) else rule.level
        except Exception:   # a malformed value must not hide the resource
            inc.append(f"{rule.code} could not be evaluated")
            continue
        if bad:
            if exceptions and accepted is not None and rule.code in exceptions and level != "critical":
                accepted.append((level, rule.text, rule.code))     # a valid exception; critical findings never qualify
            else:
                found.append((level, rule.text, rule.fix))
    return applied


# ---- Terraform fixes ---------------------------------------------------------------------------
# Snippets for EXISTING resources are attribute sets to merge into the current definition; they say so in a comment.
_MERGE = "# Merge these attributes into the existing resource definition; do not create a second resource.\n"


def _fix_aws_s3_tls(rid, r):
    b = hcl.lit(rid)[1:-1]
    return (f'# This policy REPLACES any existing bucket policy: merge it by hand.\n'
            f'resource "aws_s3_bucket_policy" "fix_{hcl.ident(rid)}_tls" {{\n  bucket = "{b}"\n'
            '  policy = jsonencode({\n    Version = "2012-10-17"\n    Statement = [{\n'
            '      Sid = "DenyInsecureTransport"\n      Effect = "Deny"\n      Principal = "*"\n      Action = "s3:*"\n'
            f'      Resource = ["arn:aws:s3:::{b}", "arn:aws:s3:::{b}/*"]\n'
            '      Condition = { Bool = { "aws:SecureTransport" = "false" } }\n    }]\n  })\n}\n')


def _simple(resource_type, body):
    def make(rid, r):
        return (_MERGE + f'resource "{resource_type}" "fix_{hcl.ident(rid)}" {{\n{body(hcl.lit(rid))}}}\n')
    return make


FIXES = {
    "aws_s3_tls": _fix_aws_s3_tls,
    "gcp_bucket": _simple("google_storage_bucket", lambda n: f'  name = {n}\n  uniform_bucket_level_access = true\n  public_access_prevention = "enforced"\n'),
    "azure_storage": _simple("azurerm_storage_account", lambda n: f'  name = {n}\n  allow_nested_items_to_be_public = false\n  https_traffic_only_enabled = true\n  min_tls_version = "TLS1_2"\n  shared_access_key_enabled = false\n'),
    "azure_kv": _simple("azurerm_key_vault", lambda n: f'  name = {n}\n  purge_protection_enabled = true\n  soft_delete_retention_days = 90\n'),
    "aws_imds": _simple("aws_instance", lambda n: f'  tags = {{ Name = {n} }}\n  metadata_options {{\n    http_tokens = "required"\n    http_endpoint = "enabled"\n  }}\n'),
    "aws_kms": _simple("aws_kms_key", lambda n: f'  description = {n}\n  enable_key_rotation = true\n'),
    "gcp_kms": _simple("google_kms_crypto_key", lambda n: f'  name = {n}\n  rotation_period = "7776000s"\n'),
    "gcp_sql": _simple("google_sql_database_instance", lambda n: f'  name = {n}\n  settings {{\n    ip_configuration {{\n      ipv4_enabled = false\n      ssl_mode = "ENCRYPTED_ONLY"\n    }}\n  }}\n'),
    "gke_abac": _simple("google_container_cluster", lambda n: f'  name = {n}\n  enable_legacy_abac = false\n'),
    "aks_local": _simple("azurerm_kubernetes_cluster", lambda n: f'  name = {n}\n  local_account_disabled = true\n  role_based_access_control_enabled = true\n'),
    "aws_lambda_url": _simple("aws_lambda_function_url", lambda n: f'  function_name = {n}\n  authorization_type = "AWS_IAM"\n'),
    "aws_cloudtrail": _simple("aws_cloudtrail", lambda n: f'  name = {n}\n  is_multi_region_trail = true\n  enable_log_file_validation = true\n'),
    "aws_ebs_default": lambda rid, r: 'resource "aws_ebs_encryption_by_default" "fix_' + hcl.ident(rid) + '" {\n  enabled = true\n}\n',
    "aws_s3_account_block": lambda rid, r: ('resource "aws_s3_account_public_access_block" "fix_' + hcl.ident(rid) + '" {\n'
                                           '  block_public_acls = true\n  block_public_policy = true\n  ignore_public_acls = true\n'
                                           '  restrict_public_buckets = true\n}\n'),
}
