# Account Data Matrix

> Synthetic Simulation Data. Evidence: `EV-3.5-01`, scanned by `scripts/audit_pan_leaks.py`.

| Data element | Stored after authorization? | Rule | Control |
| :--- | :--- | :--- | :--- |
| Full PAN (guest-checkout card on file) | Only until settlement or T+4 days, whichever is earlier, then purged | Encrypted at rest and protected under Req 3.5.1 | RBI overlay; purge event logged (`stage=PURGE`) |
| Network token (`tok_rbi_coft_*`) | Yes | Token is not PAN | Req 3.5.1 |
| Last four digits plus issuer name (`pan_last4=1111 issuer=HDFC_BANK`) | Yes | Allowed for reconciliation and logs | Never log first six digits |
| Cardholder name, expiry date | Same limits as the PAN they belong to | Purged with the PAN | RBI overlay |
| CVV / CVC / CID | No | Req 3.3.1: never retained after authorization | Scanner flags `cvv`, `cvc`, `cvv2`, `cid` key-value pairs |
| PIN block | No | Req 3.3.1 | Scanner flags `pin_block` pairs |
| Track 1 / Track 2 data | No | Req 3.3.1 | Scanner flags `%B...^` and `;PAN=...?` strings |

## Scanner coverage

`audit_pan_leaks.py` finds Luhn-valid PANs written contiguously, with spaces or with hyphens, plus the SAD patterns listed above. It does not inspect binary files, images or encrypted fields.
