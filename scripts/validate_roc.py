#!/usr/bin/env python3
"""CI gate: ties evidence, scanners, documents and data/roc_findings.json together. Exits 1 on any drift."""
import datetime
import json
import re
import sys
from pathlib import Path

from audit_auth_config import audit_auth_config
from audit_log_retention import audit_log_retention
from audit_pan_leaks import audit_pan_leaks
from audit_payment_scripts import audit_payment_scripts

ROOT = Path(__file__).resolve().parent.parent
ROC_PATH = ROOT / "data" / "roc_findings.json"
CCW_DOC = ROOT / "03-exceptions" / "appendix-c-compensating-controls.md"
POAM_DOC = ROOT / "05-remediation" / "roc-findings-and-poam.md"
DOCS = [CCW_DOC, POAM_DOC, ROOT / "02-audit-workpapers" / "pci-dss-v4-workpapers.md", ROOT / "README.md",
        ROOT / "01-scope" / "cde-scoping-and-segmentation.md", ROOT / "01-scope" / "account-data-matrix.md"]
STATUSES = {"In Place", "In Place with CCW", "Not in Place"}
HEADINGS = ["1. Constraints", "2. Objective", "3. Identified Risk", "4. Definition of Compensating Controls",
            "5. Validation of Compensating Controls", "6. Maintenance"]
EV_RE = re.compile(r"EV-\d+(?:\.\d+)*-\d+")


def read(path):
    return path.read_text(encoding="utf-8") if path.exists() else ""


def json_precheck():
    bad = []
    for f in sorted(list((ROOT / "04-evidence").glob("*.json")) + list((ROOT / "data").glob("*.json"))):
        try:
            json.loads(f.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            bad.append(f"Invalid JSON in {f.relative_to(ROOT)}: {exc}")
    return bad


def check_ccw_doc(ccw_id, expiry):
    text = read(CCW_DOC)
    if not text:
        return [f"Missing worksheet {CCW_DOC.name}"]
    issues = []
    if ccw_id not in text:
        issues.append(f"{ccw_id} not referenced in {CCW_DOC.name}")
    if expiry not in text:
        issues.append(f"Expiry {expiry} not stated in {CCW_DOC.name}")
    heads = list(re.finditer(r"^##\s+(.+)$", text, flags=re.M))
    titles = [m.group(1).strip() for m in heads]
    if titles != HEADINGS:
        return issues + [f"Appendix C headings wrong or out of order. Expected {HEADINGS}, found {titles}"]
    for i, m in enumerate(heads):
        end = heads[i + 1].start() if i + 1 < len(heads) else len(text)
        if len(text[m.end():end].strip()) < 30:
            issues.append(f"Appendix C section '{m.group(1)}' is empty")
    return issues


def main():
    errors, warnings = json_precheck(), []
    if errors:
        print("\n".join("[CI GATE FAIL] " + e for e in errors))
        sys.exit(1)
    roc = json.loads(ROC_PATH.read_text(encoding="utf-8"))
    controls = roc["controls"]
    today = datetime.date.today()
    assessment_date = datetime.date.fromisoformat(roc["metadata"]["assessment_date"])

    live = {i["requirement"]: i for i in audit_auth_config() + audit_pan_leaks()}
    for single in (audit_payment_scripts(), audit_log_retention()):
        live[single["requirement"]] = single

    known_ev = set()
    for f in (ROOT / "04-evidence").iterdir():
        known_ev |= set(EV_RE.findall(read(f)))
    for doc in DOCS:
        for ev in sorted(set(EV_RE.findall(read(doc))) - known_ev):
            errors.append(f"{doc.name} cites {ev}, which no evidence file defines")

    poam = read(POAM_DOC)
    for c in controls:
        req, status = c["requirement"], c["status"]
        if status not in STATUSES:
            errors.append(f"Req {req}: invalid status '{status}'")
            continue
        if not (ROOT / c.get("evidence_ref", "")).is_file():
            errors.append(f"Req {req}: missing evidence file '{c.get('evidence_ref')}'")
        if not str(c.get("verified_by", "")).strip():
            errors.append(f"Req {req}: missing verified_by")
        elif ".py" in str(c.get("verified_by", "")) and req not in live:
            errors.append(f"Req {req}: verified_by names a script but no scanner returned this requirement")
        if c.get("finding_id") and not re.search(rf"\b{re.escape(c['finding_id'])}\b", poam):
            errors.append(f"Req {req}: {c['finding_id']} is not in the POA&M")

        scan = live.get(req)
        if scan:
            raw = scan["status"]
            if status == "In Place" and raw != "In Place":
                errors.append(f"Drift on Req {req}: scanner says '{raw}' but ROC says 'In Place'")
            if status == "Not in Place" and raw == "In Place":
                errors.append(f"Drift on Req {req}: scanner passes natively but ROC says 'Not in Place'")
            if status == "In Place with CCW":
                ccw_id = c.get("ccw", {}).get("ccw_id")
                if raw == "In Place":
                    errors.append(f"Req {req}: control passes natively, the CCW is unnecessary")
                elif not scan.get("ccw_eligible"):
                    errors.append(f"Req {req}: scanner does not confirm CCW eligibility")
                elif scan.get("ccw_id") != ccw_id:
                    errors.append(f"Req {req}: CCW ID mismatch (ROC {ccw_id}, evidence {scan.get('ccw_id')})")

        if status == "Not in Place":
            for k in ("finding_id", "finding_summary", "remediation_plan", "remediation_due_date", "evidence_ref"):
                if not c.get(k):
                    errors.append(f"Req {req}: Not in Place without {k}")
            due = c.get("remediation_due_date")
            if due:
                try:
                    due_date = datetime.date.fromisoformat(due)
                except ValueError:
                    errors.append(f"Req {req}: invalid remediation_due_date '{due}'")
                else:
                    if due_date <= assessment_date:
                        errors.append(f"Req {req}: remediation_due_date ({due}) must be after assessment_date ({assessment_date})")
                    days = (due_date - today).days
                    if days < 0:
                        errors.append(f"Finding {c.get('finding_id')} (Req {req}) is overdue ({due})")
                    elif days <= 7:
                        warnings.append(f"Finding {c.get('finding_id')} (Req {req}) is due in {days} days")

        if status == "In Place with CCW":
            ccw = c.get("ccw", {})
            if not ccw.get("ccw_id") or not ccw.get("review_expiry_date"):
                errors.append(f"Req {req}: CCW needs ccw_id and review_expiry_date")
            else:
                errors.extend(check_ccw_doc(ccw["ccw_id"], ccw["review_expiry_date"]))
                days = (datetime.date.fromisoformat(ccw["review_expiry_date"]) - today).days
                if days < 0:
                    errors.append(f"{ccw['ccw_id']} expired on {ccw['review_expiry_date']}")
                elif days <= 30:
                    warnings.append(f"{ccw['ccw_id']} expires in {days} days")

    tally = {"total_tested": len(controls),
             "in_place": sum(c["status"] == "In Place" for c in controls),
             "in_place_with_ccw": sum(c["status"] == "In Place with CCW" for c in controls),
             "not_in_place": sum(c["status"] == "Not in Place" for c in controls)}
    if roc.get("summary") != tally:
        errors.append(f"Summary mismatch: declared {roc.get('summary')}, calculated {tally}")

    print("[ROC TALLY] " + " | ".join(f"{k}={v}" for k, v in tally.items()))
    for w in warnings:
        print("[CI WARNING] " + w)
    if errors:
        print("\n".join("[CI GATE FAIL] " + e for e in errors))
        sys.exit(1)
    print(f"[CI GATE PASS] All {len(controls)} controls, evidence IDs, deadlines and tallies verified.")


if __name__ == "__main__":
    main()
