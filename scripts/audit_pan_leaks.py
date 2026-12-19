#!/usr/bin/env python3
"""PCI DSS v4.0.1 auditor: Req 3.3.1 and 3.5.1. Finds Luhn-valid PANs (contiguous, spaced or hyphenated)
and sensitive authentication data (CVV/PIN block key-value pairs, Track 1 and Track 2 strings)."""
import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_LOG = REPO_ROOT / "04-evidence" / "req-3.5.1_sample_app_logs.txt"


def luhn_valid(number):
    digits = [int(d) for d in number]
    parity = len(digits) % 2
    total = 0
    for idx, digit in enumerate(digits):
        if idx % 2 == parity:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0


def audit_pan_leaks(path=DEFAULT_LOG):
    content = Path(path).read_text(encoding="utf-8")
    pans = []
    for match in re.finditer(r"(?<!\d)(\d(?:[ -]?\d){12,18})(?!\d)", content):
        raw = re.sub(r"[ -]", "", match.group(1))
        if 13 <= len(raw) <= 19 and luhn_valid(raw):
            pans.append(raw[:6] + "*" * (len(raw) - 10) + raw[-4:])
    kv = re.findall(r"(?i)[\"']?\b(?:cvv|cvc|cvv2|cid|pin_block)\b[\"']?\s*[:=]\s*[\"']?[A-Za-z0-9]{3,16}[\"']?", content)
    t1 = re.findall(r"%B\d{13,19}\^[^\^]+\^\d{4,}", content)
    t2 = re.findall(r";\d{13,19}=\d{4,}\?", content)
    sad = len(kv) + len(t1) + len(t2)
    return [
        {"requirement": "3.3.1", "status": "In Place" if sad == 0 else "Not in Place",
         "detail": f"post_auth_sad_hits={sad} (kv={len(kv)} track1={len(t1)} track2={len(t2)})"},
        {"requirement": "3.5.1", "status": "In Place" if not pans else "Not in Place",
         "detail": f"unmasked_luhn_pans={len(pans)}"},
    ]


if __name__ == "__main__":
    for item in audit_pan_leaks():
        print(f"[PCI DSS {item['requirement']}] {item['status']} :: {item['detail']}")
