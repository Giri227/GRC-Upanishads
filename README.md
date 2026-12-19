<p align="left">
  <img src="Images/upanishads-logo.jpg" alt="GRC-Upanishads logo" width="140">
</p>

# GRC-Upanishads · PCI DSS v4.0.1 & Payment Security Lab

![PCI DSS Compliance Gate](https://github.com/Giri227/GRC-Upanishads/actions/workflows/pci-compliance-gate.yml/badge.svg)

> **Synthetic simulation notice:** every configuration, log, topology and finding in this repository is sanitized synthetic data for a fictional Bengaluru payment aggregator, *UpanishadPay Technologies Pvt. Ltd.* PCI DSS requirement text is paraphrased in original prose. This is a portfolio lab, not a real assessment.

**Live ROC console:** https://giri227.github.io/GRC-Upanishads/ (available after GitHub Pages is enabled)

## Start here (3 minutes)

1. Open the ROC console, or run `python -m http.server 8000` and visit `http://localhost:8000`.
2. Read `05-remediation/roc-findings-and-poam.md` for the three open findings.
3. Read `03-exceptions/appendix-c-compensating-controls.md`, a six-section compensating controls worksheet.
4. Run `python scripts/validate_roc.py`. It ties evidence files, scanners, documents and ROC status together and fails on any drift.

## Posture (11 requirements tested)

| ROC status | Count | Requirements | How verified |
| :--- | :---: | :--- | :--- |
| In Place | 8 | 1.2.1, 1.3.1, 1.3.2, 3.3.1, 3.5.1, 8.3.6, 8.4.2, 8.5.1 | 3.3.1, 3.5.1 and 8.3.6 by Python scanners; the rest by manual configuration review |
| In Place with CCW | 1 | 8.3.4 (Finding F-02) | Legacy gateway has no native lockout. `CCW-8.3.4-01` is valid only while the scanner confirms `ccw_eligible=True`. Expires 2027-06-30. |
| Not in Place | 2 | 6.4.3 (F-01), 10.5.1 (F-03) | Open on the POA&M, due 2027-01-17. Flagged by `audit_payment_scripts.py` and `audit_log_retention.py`. |

## Scope boundary and regulatory overlay

- Requirement 11.6.1 (payment page tamper alerting) is deliberately out of scope. Requirement 6.4.3 is checked only for CSP presence and Subresource Integrity on external scripts; script inventory and authorization are procedural.
- RBI card-on-file overlay (the author's paraphrase of the regulatory texts): circular RBI/2022-2023/95 is modelled as allowing guest-checkout card data only until settlement or T+4 days, whichever is earlier, then purge. Until purge it is encrypted at rest and protected under Req 3.5.1. Logs hold only network tokens (`tok_rbi_coft_*`) or last four digits plus issuer name, which this lab attributes to the RBI Master Directions.

## Quick start

~~~bash
python scripts/audit_auth_config.py
python scripts/audit_pan_leaks.py
python scripts/audit_payment_scripts.py
python scripts/audit_log_retention.py
python scripts/validate_roc.py
~~~

## Repository map

~~~text
01-scope/                CDE scoping, segmentation, account data matrix
02-audit-workpapers/     testing procedures and observations per domain
03-exceptions/           Appendix C compensating controls worksheet
04-evidence/             synthetic evidence artifacts (EV-xx IDs)
05-remediation/          findings and POA&M
data/roc_findings.json   single source of truth for the console and the gate
scripts/                 four scanners plus the CI gate
assets/, index.html      static ROC console (strict CSP, no inline code)
.github/workflows/       push, pull request and weekly Monday gate
~~~

## About the gate and date checks

The gate fails when an open finding passes its due date (2027-01-17) or the CCW passes 2027-06-30. After 2027-01-17 the badge turns red until F-01 and F-03 are remediated in the evidence and `data/roc_findings.json`, or the dates are formally extended. That is intended behaviour.
