# Compensating Controls Worksheet: `CCW-8.3.4-01` (modeled on PCI DSS v4.0.1 Appendix C)

> **Classification:** Synthetic Simulation Data. UpanishadPay Technologies Pvt. Ltd.
> **Requirement:** PCI DSS v4.0.1 Requirement 8.3.4. Lock out a user ID after no more than 10 invalid attempts, for at least 30 minutes or until identity is confirmed.
> **Target component:** `cde-gw-blr-01` (`EdgeGW-400-Legacy` at `172.16.10.254/32`, Bengaluru Direct Connect cage)
> **Worksheet expiry:** `2027-06-30` (aligned with the hardware replacement date)

***

## 1. Constraints
The legacy edge gateway (`EdgeOS-4.2.1-LTS`) has no native lockout counters or timers (`max_failed_attempts = 0`), as confirmed in Vendor Hardware Advisory KB-4092. Its OpenSSH subsystem does support CA-signed user certificates. Replacement with a firewall that has native lockout needs an approved Direct Connect cutover scheduled for `2027-06-30`.

## 2. Objective
- **Original objective (customized approach for 8.3.4):** prevent an authentication factor from being guessed in an online brute-force attack against the gateway's management plane.
- **Compensating objective:** limit management reachability to one hardened bastion over SSH only (TCP/22, HTTPS management disabled) and require short-lived CA-signed SSH certificates (`PasswordAuthentication no`) issued only after Okta MFA, so network password guessing against the gateway cannot occur.

## 3. Identified Risk
Without native lockout, an adversary or a compromised jump-host session reaching `172.16.10.254/32` could guess local account passwords without triggering a 30-minute lockout.

## 4. Definition of Compensating Controls
Under PCI DSS v4.0.1 Appendix B, UpanishadPay combines existing network isolation and Okta MFA with new gateway hardening until `2027-06-30`:
1. **Single-host bastion, SSH-only isolation.** Management access to `cde-gw-blr-01` is limited to TCP/22 from `10.20.99.10/32` through `SG-OUT-02`, `nacl-admin-01` Rule 100 and the gateway ACL (`EV-1.3-01`, `seq 10` / `seq 999`).
2. **Okta-MFA-gated, short-lived SSH certificates with password login disabled.** The gateway has `password_authentication: false`, `kbd_interactive: false` and `https_mgmt_enabled: false` (`ssh_config` in `EV-8.3-01`). It accepts only certificates with `cert_max_ttl_hours: 4` from `trusted_user_ca_keys_enforced: true`. To keep brute force from moving to the certificate authority, `ssh-ca-issuer.upanishadpay.example` issues certificates only after FIDO2 or TOTP authentication under Okta's CDE access policy (`EV-8.4-01`).

## 5. Validation of Compensating Controls
- **Management plane ACL inspection (`EV-1.3-01`):** examined `SG-OUT-02`, `nacl-admin-01` Rule 100 and the gateway ACL (`seq 10` / `seq 999`). Only TCP/22 from `10.20.99.10/32` is permitted to `172.16.10.254/32`, and TCP/443 has no permit rule.
- **Password-auth rejection test (`EV-8.3-02`):** ran `ssh -o PreferredAuthentications=password 172.16.10.254` from the bastion on `2026-12-18`. The test record in `EV-8.3-01` shows an immediate `Permission denied (publickey)`.
- **Okta MFA gating inspection (`EV-8.4-01`):** `ssh-ca-issuer.upanishadpay.example` is listed in `protected_applications` and `ssh_ca_cert_issuance_mfa_required` is `true` (`FIDO2_WEBAUTHN` / `TOTP_RFC6238`).

## 6. Maintenance
- **Automated gate:** `scripts/validate_roc.py` runs on every push and every Monday (`0 6 * * 1`). It fails if the scanner stops reporting `ccw_eligible=True` for Req 8.3.4, if any cited `EV-` ID is undefined, or after `2027-06-30`. It warns 30 days before expiry.
- **Monthly review:** Network and Security Engineering recheck the bastion ACLs, the gateway `PasswordAuthentication no` setting and the Okta policy until `cde-gw-blr-01` is decommissioned on or before `2027-06-30`.
