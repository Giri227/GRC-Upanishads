#!/usr/bin/env python3
"""PCI DSS v4.0.1 auditor: Req 8.3.6 (password rules) and Req 8.3.4 (lockout) with CCW eligibility."""
import json
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_PATH = REPO_ROOT / "04-evidence" / "req-8.3.4_8.3.6_edge_router_auth.json"


def audit_auth_config(path=DEFAULT_PATH):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    pw, lock = data["password_policy"], data["lockout_policy"]
    ssh, test = data.get("ssh_config", {}), data.get("validation_test_record", {})

    min_len = int(pw.get("min_length", 0))
    complex_ok = pw.get("require_alphabetic") is True and pw.get("require_numeric") is True
    if pw.get("supports_12_char_password"):
        pw_ok = min_len >= 12 and complex_ok
    else:
        pw_ok = min_len >= 8 and complex_ok and bool(pw.get("vendor_limitation_ref"))

    attempts = int(lock.get("max_failed_attempts", 0))
    minutes = int(lock.get("lockout_duration_minutes", 0))
    native_lockout = 0 < attempts <= 10 and minutes >= 30
    ccw_controls_ok = (
        ssh.get("password_authentication") is False
        and ssh.get("kbd_interactive") is False
        and ssh.get("pubkey_authentication") is True
        and ssh.get("trusted_user_ca_keys_enforced") is True
        and int(ssh.get("cert_max_ttl_hours", 999)) <= 4
        and ssh.get("https_mgmt_enabled") is False
        and "Permission denied (publickey)" in str(test.get("result", ""))
    )
    return [
        {"requirement": "8.3.6", "status": "In Place" if pw_ok else "Not in Place",
         "detail": f"min_length={min_len} complexity={complex_ok} supports_12={pw.get('supports_12_char_password')}"},
        {"requirement": "8.3.4", "status": "In Place" if native_lockout else "Not in Place",
         "ccw_eligible": (not native_lockout) and ccw_controls_ok, "ccw_id": data.get("ccw_id"),
         "detail": f"max_failed_attempts={attempts} lockout_minutes={minutes} ccw_controls_ok={ccw_controls_ok}"},
    ]


if __name__ == "__main__":
    for item in audit_auth_config():
        print(f"[PCI DSS {item['requirement']}] {item['status']} :: {item['detail']}"
              + (f" :: ccw_eligible={item['ccw_eligible']}" if "ccw_eligible" in item else ""))
