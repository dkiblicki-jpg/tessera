# Edge WAF Terraform module evidence — 2026-12-30

Files:

- `infra/terraform/edge-waf/main.tf`
- `infra/terraform/edge-waf/variables.tf`
- `infra/terraform/edge-waf/outputs.tf`
- `.github/workflows/ci.yml` IaC matrix now includes `edge-waf`.

Configuration:

- AWS WAFv2 REGIONAL web ACL for an existing public ALB;
- AWS managed rule groups: Common, Known Bad Inputs, Amazon IP Reputation;
- per-IP rate-based rule (default 2000 requests / 5 minutes);
- CloudWatch WAF metadata logs, default retention 7 days, optional KMS CMK;
- `authorization`, `dpop` and `cookie` headers redacted; request bodies are not
  logged by this module;
- association requires the ALB ARN, so the module does not create a VPC/ALB.

Verification status:

- Terraform/tofu is not installed in the current environment, so `fmt`,
  `init`, `validate` and `plan` were not run locally for this new module.
- CI runs `terraform fmt -check`, `init -backend=false` and `validate` for
  `relay-db`, `accounts-db`, `edge-waf`; the GitHub run has not been observed.
- No live AWS deployment/plan and no WAF rule/load/DDoS test were performed.

Limitations:

- Deployment, managed-rule tuning, false-positive/availability testing, edge
  DDoS fronting and load tests remain required before production (DEV-014).
- WAF is an additional layer: it does not replace app-level DPoP, per-device
  limits, per-routing storage quotas or auth checks.
