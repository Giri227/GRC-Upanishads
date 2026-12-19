# PCI DSS v4.0.1 Technical Audit Workpapers

> **Classification:** Synthetic Simulation Data. UpanishadPay Technologies Pvt. Ltd.
> **Assessment date:** 2026-12-18
> **Scope note:** Requirement 11.6.1 is deliberately out of scope. Requirement 6.4.3 is checked for CSP presence and SRI on external scripts only; script inventory and authorization are procedural.

## Summary of tested controls (11 requirements)

| Req | Domain | Method | Evidence | Result | Ref |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 1.2.1 | CDE segmentation | Manual review | `EV-1.3-01` | In Place | - |
| 1.3.1 | CDE segmentation | Manual review | `EV-1.3-01` | In Place | - |
| 1.3.2 | CDE segmentation | Manual review | `EV-1.3-01` | In Place | - |
| 3.3.1 | Account data | `audit_pan_leaks.py` | `EV-3.5-01` | In Place | - |
| 3.5.1 | Account data | `audit_pan_leaks.py` | `EV-3.5-01` | In Place | - |
| 6.4.3 | Payment scripts | `audit_payment_scripts.py` (partial) | `EV-6.4.3-01` | Not in Place | F-01 |
| 8.3.4 | Authentication | `audit_auth_config.py` + `validate_roc.py` | `EV-8.3-01`, `EV-8.3-02` | In Place with CCW | F-02, CCW-8.3.4-01 |
| 8.3.6 | Authentication | `audit_auth_config.py` | `EV-8.3-01` | In Place | 8-character fallback |
| 8.4.2 | MFA | Manual review | `EV-8.4-01` | In Place | - |
| 8.5.1 | MFA | Manual review | `EV-8.4-01` | In Place | - |
| 10.5.1 | Log retention | `audit_log_retention.py` | `EV-10.5-01` | Not in Place | F-03 |

## Detailed testing procedures and observations

### Domain 1: CDE Network Segmentation (`Req 1.2.1`, `1.3.1`, `1.3.2`)
- **Testing procedure (examine):** Inspected normalized AWS security groups, stateless NACLs (`nacl-cde-01` for `10.20.1.0/24`, `nacl-admin-01` for `10.20.99.0/24`) and the Bengaluru edge gateway ACL (`EV-1.3-01`).
- **Observation:**
  - **Inbound (1.3.1):** Security groups use allow-list rules (`SG-IN-01`, `SG-IN-02`, `SG-IN-03`) with implicit deny. `nacl-cde-01` evaluates Rule 50 (deny corporate Wi-Fi `10.99.0.0/16`) before Rule 100 (allow TCP/443), Rule 110 (acquirer return traffic) and the default deny. `nacl-admin-01` permits PAW traffic to the bastion on TCP/22 (Rule 90) and to the SSH CA on TCP/443 (Rule 95). The gateway ACL permits only TCP/22 from `10.20.99.10/32` (`seq 10`) and denies the rest (`seq 999`).
  - **Outbound (1.3.2):** Security groups limit egress to the acquirer (`198.51.100.10/32:443`), the gateway (`172.16.10.254/32:22`), the KMS endpoint and the Okta tenant (`SG-OUT-01` to `SG-OUT-04`). NACL Rule 120 on `nacl-cde-01` permits ephemeral return ports, so the security groups are the enforcing control for destination restriction. `nacl-admin-01` has explicit return-traffic rules (110, 115, 120, 125).
- **Verdict:** In Place across 1.2.1, 1.3.1 and 1.3.2.

### Domain 2: Account Data (`Req 3.3.1`, `3.5.1`)
- **Testing procedure (examine and automated scan):** Ran `python scripts/audit_pan_leaks.py` against the payment log export (`EV-3.5-01`). It finds Luhn-valid PANs (contiguous, spaced, hyphenated) and SAD: `cvv`/`cvc`/`cvv2`/`cid`/`pin_block` pairs and Track 1 / Track 2 strings.
- **Observation:** No unmasked PANs and no SAD found. Post-settlement records carry only network tokens (`tok_rbi_coft_*`) or `pan_last4` plus `issuer`. The log shows the guest card-on-file purge event.
- **Verdict:** In Place across 3.3.1 and 3.5.1.

### Domain 3: Payment Page Scripts (`Req 6.4.3`)
- **Testing procedure (automated, partial):** Ran `python scripts/audit_payment_scripts.py` against the hosted checkout page (`EV-6.4.3-01`) for a Content-Security-Policy and an SRI hash on every external script. Script inventory and change authorization are procedural and not covered.
- **Observation:** The page has no Content-Security-Policy, and `https://analytics.vendor-metrics.example/tag.js` loads without an integrity hash.
- **Verdict:** Not in Place, Finding F-01 (due 2027-01-17).

### Domain 4: Authentication and Lockout (`Req 8.3.4`, `8.3.6`)
- **Testing procedure (automated config audit):** Ran `python scripts/audit_auth_config.py` against the gateway export (`EV-8.3-01`) and its validation record (`EV-8.3-02`).
- **Observation (8.3.6):** The device cannot support 12 characters (Vendor Hardware Advisory KB-4092). The 8-character fallback with alphabetic and numeric complexity is enforced. **In Place.**
- **Observation (8.3.4):** Native lockout is absent (`max_failed_attempts=0`). The scanner reports `Not in Place` natively and `ccw_eligible=True` because password and keyboard-interactive login are off, CA-signed certificates with a 4-hour TTL are enforced, HTTPS management is off and the password-rejection test is recorded. **In Place with CCW** via `CCW-8.3.4-01` (Finding F-02, hardware replacement by 2027-06-30).

### Domain 5: Multi-Factor Authentication (`Req 8.4.2`, `8.5.1`)
- **Testing procedure (examine):** Inspected the Okta CDE access policy export (`EV-8.4-01`).
- **Observation:** MFA is mandatory for all non-console and remote CDE access (`admin_bypass_allowed=false`), limited to `FIDO2_WEBAUTHN` and `TOTP_RFC6238`, with replay protection enabled (`replay_protection_enabled=true`). The same policy governs SSH certificate issuance on `ssh-ca-issuer.upanishadpay.example` (`ssh_ca_cert_issuance_mfa_required=true`).
- **Verdict:** In Place across 8.4.2 and 8.5.1.

### Domain 6: Audit Log Retention (`Req 10.5.1`)
- **Testing procedure (automated config audit):** Ran `python scripts/audit_log_retention.py` against the S3 lifecycle export (`EV-10.5-01`).
- **Observation:** Logs stay online for 95 days (at least 92 required), but the rule expires them at day 95 with no archive transition, against 365 days required.
- **Verdict:** Not in Place, Finding F-03 (due 2027-01-17).
