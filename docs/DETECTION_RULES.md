# Detection Rules Catalogue

CloudGuard Audit evaluates 18 deterministic rules across 6 security categories. Missing or wrongly typed evidence fields return `not_evaluated` rather than silently passing.

## Severity Model

- **CRITICAL:** Direct public exposure or unrestricted control enabling immediate compromise/data tampering.
- **HIGH:** Significant misconfiguration affecting management planes, privileged identity, encryption, or audit trails.
- **MEDIUM:** Defense-in-depth weakness (encryption, credential age, public compute IP).
- **LOW:** Operational visibility or hygiene gap (missing bucket logs, dormant privileged role).
- **INFO:** Broad policy allowance warranting periodic review.

## Rules Matrix

| Rule ID | Category | Severity | Resource Types | Description |
| --- | --- | --- | --- | --- |
| `STOR-001` | Storage | HIGH | `storage_bucket` | Public access enabled on bucket/container |
| `STOR-002` | Storage | HIGH | `storage_bucket` | Anonymous read access enabled |
| `STOR-003` | Storage | CRITICAL | `storage_bucket` | Anonymous write access enabled |
| `STOR-004` | Storage | MEDIUM | `storage_bucket`, `encryption_config` | Encryption at rest explicitly disabled |
| `STOR-005` | Storage | LOW | `storage_bucket` | Storage access logging explicitly disabled |
| `IAM-001` | Identity & Access | CRITICAL | `iam_policy`, `iam_role`, `iam_user` | Wildcard administrative Allow permissions (`*` on `*`) |
| `IAM-002` | Identity & Access | HIGH | `iam_role` | Privileged role assumable by broad/public principal |
| `IAM-003` | Identity & Access | MEDIUM | `iam_user`, `iam_role` | Access key age exceeds threshold (default 90 days) |
| `IAM-004` | Identity & Access | HIGH | `iam_user` | MFA disabled for privileged human identity |
| `IAM-005` | Identity & Access | LOW | `iam_role` | Unused or unattached privileged role |
| `NET-001` | Network | HIGH | `network_rule` | Management port (SSH/RDP/Telnet/WinRM) open to internet |
| `NET-002` | Network | CRITICAL | `network_rule` | Database port open to internet |
| `NET-003` | Network | CRITICAL | `network_rule` | Inbound rule allows all ports from `0.0.0.0/0` or `::/0` |
| `NET-004` | Network | INFO | `network_rule` | Broad outbound all-ports egress to public internet |
| `DATA-001` | Data | CRITICAL | `database_instance` | Managed database publicly accessible |
| `DATA-002` | Data | HIGH | `database_instance` | Database encryption at rest disabled |
| `COMP-001` | Compute | MEDIUM | `compute_instance` | Compute instance assigned a public IP against policy |
| `LOG-001` | Logging | HIGH | `logging_config` | Cloud audit trail/activity logging disabled |
