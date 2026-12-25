"""Storage security rules (STOR-001 through STOR-005)."""

from __future__ import annotations

from app.engine.rules.base import AuditPolicyConfig, BaseRule, RuleEvaluation
from app.engine.severity import Severity
from app.schemas.resource import NormalizedResource


class PublicStorageBucketRule(BaseRule):
    rule_id = "STOR-001"
    title = "Storage bucket or container permits public access"
    category = "Storage"
    severity = Severity.HIGH
    severity_rationale = "Publicly accessible object storage risks unintended exposure of stored data."
    description = "Checks whether object storage is configured to allow public access."
    applicable_resource_types = ("storage_bucket",)
    required_fields = ("configuration.public_access",)

    def evaluate(self, resource: NormalizedResource, policy: AuditPolicyConfig) -> RuleEvaluation:
        if "public_access" not in resource.configuration:
            return self.not_evaluated(
                resource, "Missing 'configuration.public_access' field in snapshot."
            )
        val = resource.configuration.get("public_access")
        if not isinstance(val, bool):
            return self.not_evaluated(
                resource, "Field 'configuration.public_access' is not a boolean value."
            )
        if val is True:
            return self.make_finding(
                resource,
                description="The snapshot indicates that public access is enabled on this storage bucket/container.",
                evidence=[{"field": "configuration.public_access", "observed": True, "expected": False}],
                impact="Objects inside this bucket/container may be exposed to unauthenticated internet users.",
                remediation=[
                    "Confirm whether public hosting is an explicit business requirement.",
                    "Enable account-level and bucket-level public access blocks where not required.",
                    "Use signed URLs or a CDN with restricted origin access for approved public assets.",
                ],
            )
        return self.no_finding(resource, "Public access is disabled.")


class AnonymousReadAccessRule(BaseRule):
    rule_id = "STOR-002"
    title = "Anonymous read access is enabled on storage"
    category = "Storage"
    severity = Severity.HIGH
    severity_rationale = "Unauthenticated read access allows anyone on the internet to download stored objects."
    description = "Checks whether anonymous or unauthenticated principals can read objects."
    applicable_resource_types = ("storage_bucket",)
    required_fields = ("configuration.anonymous_read",)

    def evaluate(self, resource: NormalizedResource, policy: AuditPolicyConfig) -> RuleEvaluation:
        if "anonymous_read" not in resource.configuration:
            return self.not_evaluated(
                resource, "Missing 'configuration.anonymous_read' field in snapshot."
            )
        val = resource.configuration.get("anonymous_read")
        if not isinstance(val, bool):
            return self.not_evaluated(
                resource, "Field 'configuration.anonymous_read' is not a boolean value."
            )
        if val is True:
            return self.make_finding(
                resource,
                description="Anonymous or unauthenticated read permissions are granted on this storage resource.",
                evidence=[{"field": "configuration.anonymous_read", "observed": True, "expected": False}],
                impact="Sensitive files, backups, or internal artifacts could be enumerated and exfiltrated without credentials.",
                remediation=[
                    "Remove public/anonymous read grants (e.g., AllUsers, *, public-read ACLs).",
                    "Switch access controls to least-privilege IAM policies or SAS/signed URLs.",
                    "Review access logs for unexpected external downloads.",
                ],
            )
        return self.no_finding(resource, "Anonymous read access is disabled.")


class AnonymousWriteAccessRule(BaseRule):
    rule_id = "STOR-003"
    title = "Anonymous write access is enabled on storage"
    category = "Storage"
    severity = Severity.CRITICAL
    severity_rationale = "Unauthenticated write access enables malware hosting, data tampering, and ransomware/cost abuse."
    description = "Checks whether anonymous or unauthenticated principals can upload, overwrite, or delete objects."
    applicable_resource_types = ("storage_bucket",)
    required_fields = ("configuration.anonymous_write",)

    def evaluate(self, resource: NormalizedResource, policy: AuditPolicyConfig) -> RuleEvaluation:
        if "anonymous_write" not in resource.configuration:
            return self.not_evaluated(
                resource, "Missing 'configuration.anonymous_write' field in snapshot."
            )
        val = resource.configuration.get("anonymous_write")
        if not isinstance(val, bool):
            return self.not_evaluated(
                resource, "Field 'configuration.anonymous_write' is not a boolean value."
            )
        if val is True:
            return self.make_finding(
                resource,
                description="Anonymous or unauthenticated write permissions are enabled on this storage resource.",
                evidence=[{"field": "configuration.anonymous_write", "observed": True, "expected": False}],
                impact="Any internet user could upload malicious content, corrupt production data, or generate extreme storage/egress charges.",
                remediation=[
                    "Immediately remove anonymous write/delete grants from bucket policies and ACLs.",
                    "Enforce authenticated uploads with scoped, time-bound presigned URLs if external upload is needed.",
                    "Enable object versioning and review recent object modifications.",
                ],
            )
        return self.no_finding(resource, "Anonymous write access is disabled.")


class StorageEncryptionDisabledRule(BaseRule):
    rule_id = "STOR-004"
    title = "Storage encryption at rest is disabled"
    category = "Storage"
    severity = Severity.MEDIUM
    severity_rationale = "Encryption at rest provides defense-in-depth protection for stored data and supports compliance requirements."
    description = "Checks whether server-side encryption at rest is explicitly disabled."
    applicable_resource_types = ("storage_bucket", "encryption_config")
    required_fields = ("configuration.encryption_at_rest",)

    def evaluate(self, resource: NormalizedResource, policy: AuditPolicyConfig) -> RuleEvaluation:
        if "encryption_at_rest" not in resource.configuration:
            return self.not_evaluated(
                resource,
                "Missing 'configuration.encryption_at_rest' field; encryption status is unknown.",
            )
        val = resource.configuration.get("encryption_at_rest")
        if not isinstance(val, bool):
            return self.not_evaluated(
                resource, "Field 'configuration.encryption_at_rest' is not a boolean value."
            )
        if val is False:
            return self.make_finding(
                resource,
                description="Encryption at rest is explicitly disabled for this resource.",
                evidence=[{"field": "configuration.encryption_at_rest", "observed": False, "expected": True}],
                impact="Stored data lacks a cryptographic layer at rest, increasing exposure risk and failing standard security baselines.",
                remediation=[
                    "Enable default server-side encryption using provider-managed or customer-managed keys (KMS/Key Vault/CMEK).",
                    "Apply bucket/storage policies requiring encryption headers on object uploads where applicable.",
                    "Document key rotation schedules and access policies.",
                ],
            )
        return self.no_finding(resource, "Encryption at rest is enabled.")


class StorageAccessLoggingDisabledRule(BaseRule):
    rule_id = "STOR-005"
    title = "Storage access logging is disabled"
    category = "Storage"
    severity = Severity.LOW
    severity_rationale = "Missing access logs hinder forensic investigation and detection of unauthorized data access."
    description = "Checks whether server access or data-access logging is enabled for storage."
    applicable_resource_types = ("storage_bucket",)
    required_fields = ("configuration.access_logging",)

    def evaluate(self, resource: NormalizedResource, policy: AuditPolicyConfig) -> RuleEvaluation:
        if "access_logging" not in resource.configuration:
            return self.not_evaluated(
                resource, "Missing 'configuration.access_logging' field in snapshot."
            )
        val = resource.configuration.get("access_logging")
        if not isinstance(val, bool):
            return self.not_evaluated(
                resource, "Field 'configuration.access_logging' is not a boolean value."
            )
        if val is False:
            return self.make_finding(
                resource,
                description="Access logging is explicitly disabled on this storage bucket/container.",
                evidence=[{"field": "configuration.access_logging", "observed": False, "expected": True}],
                impact="Unauthorized reads, tampering, or exfiltration attempts may go undetected and lack forensic audit trails.",
                remediation=[
                    "Enable server access logging or provider data-event logging to a dedicated, write-restricted log sink.",
                    "Configure retention policies and automated alerting for anomalous access patterns.",
                ],
            )
        return self.no_finding(resource, "Access logging is enabled.")


STORAGE_RULES: list[BaseRule] = [
    PublicStorageBucketRule(),
    AnonymousReadAccessRule(),
    AnonymousWriteAccessRule(),
    StorageEncryptionDisabledRule(),
    StorageAccessLoggingDisabledRule(),
]
