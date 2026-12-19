# ROC Findings and Plan of Action and Milestones (POA&M)

> **Entity:** UpanishadPay Technologies Pvt. Ltd. (synthetic simulation). **Baseline:** 2026-12-18.
> **CI enforcement:** `scripts/validate_roc.py` fails if an open finding passes `2027-01-17` or `CCW-8.3.4-01` passes `2027-06-30`.

| ID | Req | Severity | Defect | Root cause | Remediation plan | Owner | Due | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| F-01 | 6.4.3 | High | Checkout page (`EV-6.4.3-01`) has no Content-Security-Policy and loads `https://analytics.vendor-metrics.example/tag.js` without an SRI hash. | A marketing analytics tag was added to the checkout template without a security CI check. | 1. Remove the script or pin an `sha384` SRI hash. 2. Enforce a strict CSP header. 3. Record a script inventory with business justification. | Frontend Security Lead | 2027-01-17 | Not in Place (open) |
| F-02 | 8.3.4 | Medium | Edge gateway `cde-gw-blr-01` has no native lockout (`max_failed_attempts=0`). | Hardware limitation, Vendor Advisory KB-4092. | 1. Maintain `CCW-8.3.4-01` (bastion-only SSH, password login disabled, 4-hour Okta-MFA-gated certificates). 2. Replace the gateway with a firewall that has native lockout and 16-character passwords. | Network Infrastructure Lead | 2027-06-30 | In Place with CCW |
| F-03 | 10.5.1 | Medium | Audit log bucket (`EV-10.5-01`) expires logs at 95 days instead of keeping them 365 days. | Lifecycle rule has `expiration_days: 95` and no archive transition. | Transition logs from STANDARD to GLACIER_IR at day 95 (92 or more days online) and set `expiration_days` to 366. | Cloud Platform Engineer | 2027-01-17 | Not in Place (open) |
