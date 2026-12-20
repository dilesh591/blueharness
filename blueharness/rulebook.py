"""Curated rule templates for the techniques the harness understands.

Nothing here is copied from a report: a report can only say WHICH technique id it mentions (checked against this
table) or which indicator it lists (checked by iocs.extract). The rule text itself comes from this file.

Each technique has a refinement ladder, ordered from the naive rule an analyst would write first to the tightest one
we have. The detection loop walks the ladder one step at a time and accepts the first rung that earns it, or gives
up when the ladder ends. Some techniques deliberately have no rung that passes: a log rule cannot separate them from
normal activity, and saying so is the correct output.
"""
from __future__ import annotations

from . import sigma

NAMES = {
    "T1059.001": "PowerShell encoded command", "T1003.001": "LSASS memory access", "T1105": "Ingress tool transfer",
    "T1547.001": "Registry run key persistence", "T1021.002": "SMB lateral movement", "T1136.001": "New local admin account",
}
LEVEL = {"T1059.001": "high", "T1003.001": "high", "T1105": "medium", "T1547.001": "medium", "T1021.002": "medium",
         "T1136.001": "high"}

PS_ARGS = [" -enc", " -ec ", " -e "]

# technique -> list of (selections, condition) from naive to tight
LADDER: dict[str, list[tuple[dict, str]]] = {
    "T1059.001": [
        ({"selection": {"event": "process_create", "Image|endswith": "powershell.exe"}}, "selection"),
        ({"selection": {"event": "process_create", "CommandLine|contains": PS_ARGS}}, "selection"),
        ({"selection": {"event": "process_create", "CommandLine|contains": PS_ARGS},
          "filter": {"CommandLine|contains": " -encoding"}}, "selection and not filter"),
    ],
    "T1003.001": [
        ({"selection": {"event": "lsass_access"}}, "selection"),
        ({"selection": {"event": "lsass_access"}, "filter": {"process|endswith": ["msmpeng.exe", "werfault.exe"]}},
         "selection and not filter"),
    ],
    "T1105": [
        ({"selection": {"event": "file_write", "path|contains": "\\appdata\\"}}, "selection"),
        ({"selection": {"event": "file_write", "path|contains": ["\\appdata\\", "\\temp\\"],
                        "path|endswith": [".exe", ".dll"]}}, "selection"),
        ({"selection": {"event": "file_write", "path|contains": ["\\appdata\\", "\\temp\\"],
                        "path|endswith": [".exe", ".dll"]}, "filter": {"path|contains": "\\microsoft\\teams\\"}},
         "selection and not filter"),
    ],
    "T1547.001": [
        ({"selection": {"event": "registry_run_key"}}, "selection"),
        ({"selection": {"event": "registry_run_key"}, "filter": {"TargetObject|endswith": ["\\onedrive", "\\securityhealth"]}},
         "selection and not filter"),
    ],
    "T1021.002": [
        ({"selection": {"event": "smb_connection"}}, "selection"),
    ],
    "T1136.001": [
        ({"selection": {"event": "new_admin_account"}}, "selection"),
    ],
}


def technique_rule(tid: str, stage: int = 0) -> dict:
    ladder = LADDER[tid]
    sels, cond = ladder[min(stage, len(ladder) - 1)]
    tag = "attack." + tid.lower()
    return sigma.build(f"{NAMES[tid]} (v{stage})", f"Detects {NAMES[tid].lower()} ({tid}) from endpoint events",
                       [tag], sels, cond, LEVEL[tid])


def stages(tid: str) -> int:
    return len(LADDER[tid])


def ioc_rule(kind: str, value: str) -> dict:
    """A rule for one indicator that passed iocs.extract. Hashes have no field in the sample logs, so no rule."""
    if kind == "ip":
        sels = {"selection": {"event": "conn_out", "dest": value}}
    elif kind == "domain":
        sels = {"selection": {"event": "dns_query", "query|endswith": value}}
    else:
        raise sigma.RuleError(f"no log field to match a {kind}")
    return sigma.build(f"Traffic to reported {kind}", f"Connection or lookup involving a reported {kind}",
                       ["bh.ioc"], sels, "selection", "medium")


def matcher_key(kind: str, value: str):
    """(event name, field, modifier) used to find the incident events an indicator rule must catch."""
    return ("conn_out", "dest", None) if kind == "ip" else ("dns_query", "query", "endswith")
