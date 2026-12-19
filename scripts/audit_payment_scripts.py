#!/usr/bin/env python3
"""PCI DSS v4.0.1 auditor: Req 6.4.3 (partial). Checks CSP presence and SRI on external scripts only."""
import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_HTML = REPO_ROOT / "04-evidence" / "req-6.4.3_checkout_page.html"


def audit_payment_scripts(path=DEFAULT_HTML):
    html = Path(path).read_text(encoding="utf-8")
    html_no_comments = re.sub(r"<!--.*?-->", "", html, flags=re.S)
    has_csp = re.search(r"content-security-policy", html_no_comments, re.I) is not None
    missing_sri = []
    for tag in re.finditer(r"<script\b([^>]*)>", html_no_comments, re.I):
        attrs = tag.group(1)
        src = re.search(r"src\s*=\s*[\"']([^\"']+)", attrs, re.I)
        if not src or not re.match(r"(https?:)?//", src.group(1)):
            continue
        if not re.search(r"integrity\s*=\s*[\"']sha(256|384|512)-", attrs, re.I):
            missing_sri.append(src.group(1))
    ok = has_csp and not missing_sri
    return {"requirement": "6.4.3", "status": "In Place" if ok else "Not in Place",
            "detail": f"csp_present={has_csp} external_scripts_without_sri={missing_sri}"}


if __name__ == "__main__":
    r = audit_payment_scripts()
    print(f"[PCI DSS {r['requirement']}] {r['status']} :: {r['detail']}")
