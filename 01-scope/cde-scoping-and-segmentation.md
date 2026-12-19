# CDE Scoping and Segmentation

> Synthetic Simulation Data. UpanishadPay Technologies Pvt. Ltd., PCI DSS v4.0.1. Network evidence: `EV-1.3-01`.

## System classification

| System | Classification | Basis |
| :--- | :--- | :--- |
| Hosted checkout ALB + WAF and payment-auth API (`10.20.1.0/24`, AWS `ap-south-1`) | **CDE** | Handles account data in transit and tokenization. |
| Bengaluru Direct Connect cage (`172.16.10.0/24`) including edge gateway `cde-gw-blr-01` (`172.16.10.254/32`) | **CDE-connected, security-impacting** | The whole /24 is in scope. The gateway segments the CDE and has no native lockout (see `CCW-8.3.4-01`). |
| Admin bastion (`10.20.99.10/32`) | **Connected-to / security-impacting** | Sole permitted source of management traffic to the gateway. |
| Internal SSH certificate authority (`ssh-ca-issuer.upanishadpay.example`, `10.20.99.20/32`) | **Connected-to / security-impacting** | Signs 4-hour administrative SSH certificates. The signing key lives in AWS KMS (`ap-south-1`, VPC endpoint `10.20.99.30/32`). Issuance is gated by Okta MFA (`EV-8.4-01`). Compromise of this system bypasses the compensating control, so it is treated as in scope. |
| Privileged access workstations (`10.20.98.0/24`) | **Connected-to / security-impacting** | Administrative origin for bastion and CA access. |
| Okta identity provider (SaaS) | **Security-impacting** | Enforces MFA for CDE and certificate issuance. |
| S3 audit log bucket `upanishadpay-cde-audit-logs-prod` | **Security-impacting** | Holds CDE audit logs (Req 10; open Finding F-03). |
| Corporate Wi-Fi (`10.99.0.0/16`) | **Out of scope, isolated** | Denied at `nacl-cde-01` Rule 50 before any allow rule. |
| Acquirer authorization endpoint (`198.51.100.10/32`) | **Third party** | Only outbound TCP/443 from the CDE. |

## Segmentation controls

- Stateful security groups use allow-list rules with implicit deny. Stateless NACLs add subnet-level guardrails (`nacl-cde-01`, `nacl-admin-01`) and include explicit return-traffic rules because NACLs do not track connections.
- Management of `cde-gw-blr-01` is limited to TCP/22 from `10.20.99.10/32`, enforced by `SG-OUT-02`, `nacl-admin-01` Rule 100 and the gateway ACL (`seq 10` / `seq 999`).

## Diagram

~~~text
 Internet --443--> [ALB+WAF] --> [payment-auth API]  10.20.1.0/24 (CDE) --443--> Acquirer
 Corp Wi-Fi 10.99.0.0/16 --X (nacl-cde-01 Rule 50)

 PAWs 10.20.98.0/24 --22--> [Bastion 10.20.99.10] --22--> [cde-gw-blr-01 172.16.10.254]
                    --443-> [SSH CA 10.20.99.20] --> KMS endpoint 10.20.99.30, Okta MFA
 Connected-to / security-impacting: PAWs, bastion, SSH CA, KMS endpoint, Okta, audit log bucket
~~~
