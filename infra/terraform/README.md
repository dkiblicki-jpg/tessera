# Infrastructure as code

Three modules currently exist:

- `relay-db` — non-negotiable transport-buffer guardrail:
  - `backup_retention_period = 0` (no automated backups/PITR);
  - `skip_final_snapshot = true` (no final snapshot);
  - no snapshot resources, no snapshot copies, no WAL archive;
  - no CloudWatch log exports; PostgreSQL statement logging disabled;
  - customer-managed KMS key, storage encrypted, Multi-AZ, private subnets;
  - ingress only from the relay service security group.
- `accounts-db` — recoverable account/auth metadata, **separate** from relay:
  - backup retention 7..35 days (default 35), final snapshot, deletion protection;
  - KMS keys split by purpose: field encryption, HMAC, ES256 signing, RDS storage;
  - Secret Manager shells for Twilio/FCM/APNs; values injected out-of-band;
  - ingress only from auth/push service security groups.
- `edge-waf` — AWS WAFv2 for the public ALB (REGIONAL):
  - managed common/known-bad-inputs/IP-reputation rule groups;
  - per-IP rate-based rule (default 2000 requests / 5 min);
  - CloudWatch WAF metadata logs, 7-day default retention, KMS optional;
  - Authorization/DPoP/Cookie headers redacted; request bodies are not logged by
    this module;
  - associated to an existing ALB ARN. It does not create the VPC/ALB.

Still required before production: VPC, ALB/edge fronting, service mesh/IAM role policies,
audit storage, monitoring, remote state/locking and environment overlays. Do not
use the relay module for the account database: account metadata must have
backups/PITR. Do not link relay backups to account data.

`terraform plan` must show `backup_retention_period = 0`. A plan that enables
backups, PITR, snapshots or log exports for the relay must fail review and be
treated as an incident if applied. The module does not replace account-level
AWS Config/SCP controls; add those separately and verify in runbook RB-02.

No module has been validated against a live AWS account in this
repository. Terraform/tofu is not installed in the current environment, so the
new `edge-waf` module's fmt/init/validate/plan have not been run locally; the
provider download for the earlier DB modules was also blocked by registry 403.
`init/validate/plan` must run in CI and in a non-production account with
remote state before apply. CI validates all modules (`relay-db`, `accounts-db`,
`edge-waf`). Never commit `terraform.tfstate` or credentials.
