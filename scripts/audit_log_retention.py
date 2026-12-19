#!/usr/bin/env python3
"""PCI DSS v4.0.1 auditor: Req 10.5.1. Needs >= 365 days total retention and >= 92 days immediately available."""
import json
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_PATH = REPO_ROOT / "04-evidence" / "req-10.5.1_s3_log_lifecycle.json"


def audit_log_retention(path=DEFAULT_PATH):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    need_online = int(data.get("required_online_days", 92))
    need_total = int(data.get("required_total_days", 365))
    rules = [r for r in data.get("bucket_lifecycle_rules", []) if r.get("status") == "Enabled"]
    if not rules:
        return {"requirement": "10.5.1", "status": "Not in Place", "detail": "no enabled lifecycle rule"}
    rule = next(iter(rules))
    online = int(rule.get("online_availability_days", 0))
    total = int(rule.get("expiration_days", 0))
    ok = online >= need_online and total >= need_total
    return {"requirement": "10.5.1", "status": "In Place" if ok else "Not in Place",
            "detail": f"online_days={online} (need>={need_online}) total_days={total} (need>={need_total})"}


if __name__ == "__main__":
    r = audit_log_retention()
    print(f"[PCI DSS {r['requirement']}] {r['status']} :: {r['detail']}")
