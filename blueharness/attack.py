"""Map raw events to MITRE ATT&CK techniques (small, explainable rule set)."""
from __future__ import annotations

import re

_FLAG = re.compile(r"(?:^|\s)[-/]([A-Za-z]+)(?=\s|$)")


def _encoded_command(cmd: str) -> bool:
    """PowerShell accepts any prefix of -EncodedCommand (-e, -en, -enc ...) plus the alias -ec."""
    for tok in _FLAG.findall(cmd):
        t = tok.lower()
        if t == "ec" or ("encodedcommand".startswith(t) and t.startswith("e")):
            return True
    return False


# High-signal events we cannot interpret yet. Seeing one means "unknown", never "benign".
UNMAPPED_SIGNALS = {"wmi_event_subscription", "scheduled_task_create", "service_install", "dll_sideload",
                    "token_impersonation", "process_injection", "disable_security_tool", "shadow_copy_delete",
                    "gpo_modified", "kerberoast", "dcsync", "mfa_method_added", "mailbox_rule_created"}


def unmapped(events: list[dict]) -> list[str]:
    return sorted({str(e.get("event")) for e in events if isinstance(e, dict) and e.get("event") in UNMAPPED_SIGNALS})


def classify(ev: dict) -> tuple[str, str, str] | None:
    """Return (tactic, technique_id, name) for one event, or None if benign/unknown."""
    kind = ev.get("event", "")
    d = ev.get("details", {}) or {}
    cmd = " " + str(d.get("CommandLine", "")) + " "
    ps = (str(d.get("Image", "")) + cmd).lower()
    if kind == "process_create" and ("powershell" in ps or "pwsh" in ps) and _encoded_command(cmd):
        return ("Execution", "T1059.001", "PowerShell (encoded command)")
    if kind == "file_write":
        p = str(d.get("path", "")).lower()
        if p.endswith((".exe", ".dll")) and ("appdata" in p or "\\temp\\" in p):
            return ("Command and Control", "T1105", "Ingress Tool Transfer")
    if kind == "registry_run_key":
        return ("Persistence", "T1547.001", "Registry Run Keys")
    if kind == "lsass_access":
        return ("Credential Access", "T1003.001", "LSASS Memory")
    if kind == "smb_connection":
        return ("Lateral Movement", "T1021.002", "SMB/Windows Admin Shares")
    if kind == "new_admin_account":
        return ("Persistence", "T1136.001", "Create Local Account")
    return None


def classify_events(events: list[dict]) -> list[dict]:
    """Classify a time-ordered event list, including the brute-force-then-success pattern."""
    out = []
    fails: dict[str, int] = {}
    for ev in events:
        hit = classify(ev)
        if ev.get("event") == "auth_failure":
            key = str(ev.get("user"))
            fails[key] = fails.get(key, 0) + 1
        elif ev.get("event") == "auth_success" and fails.get(str(ev.get("user")), 0) >= 5:
            hit = ("Credential Access", "T1110", "Brute Force")
        if hit:
            out.append({"ts": ev.get("ts"), "host": ev.get("host"), "event": ev.get("event"),
                        "tactic": hit[0], "technique": hit[1], "name": hit[2]})
    return out


def event_id(ev: dict) -> str:
    """Stable short id of an event, so every claim in a report can point at the evidence it came from."""
    import hashlib
    import json
    return "E-" + hashlib.sha256(json.dumps(ev, sort_keys=True, default=str).encode()).hexdigest()[:8]


def parse_ts(ev: dict):
    """Epoch seconds of an event, or None when the timestamp is missing or unreadable."""
    from datetime import datetime
    try:
        dt = datetime.fromisoformat(str(ev.get("ts")).replace("Z", "+00:00"))
    except (ValueError, OSError, OverflowError):
        return None
    if dt.tzinfo is None:       # a time with no zone is ambiguous: it cannot be ordered against other sources
        return None
    return dt.timestamp()
