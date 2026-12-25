"""Data, compute, and logging security rules (DATA-001, DATA-002, COMP-001, LOG-001)."""

from __future__ import annotations

from app.engine.rules.base import AuditPolicyConfig, BaseRule, RuleEvaluation
from app.engine.severity import Severity
from app.schemas.resource import NormalizedResource


class PublicDatabaseInstanceRule(BaseRule):
    rule_id = "DATA-001"
    title = "Managed database is publicly accessible"
    category = "Data"
    severity = Severity.CRITICAL
    severity_rationale = "Publicly routable managed databases expose high-value structured data directly to internet threats."
    description = "Checks whether a managed database instance is marked publicly accessible."
    applicable_resource_types = ("database_instance",)
    required_fields = ("configuration.publicly_accessible",)

    def evaluate(self, resource: NormalizedResource, policy: AuditPolicyConfig) -> RuleEvaluation:
        cfg = resource.configuration
        if "publicly_accessible" not in cfg:
            return self.not_evaluated(
                resource, "Missing 'configuration.publicly_accessible' field in snapshot."
            )
        val = cfg.get("publicly_accessible")
        if not isinstance(val, bool):
            return self.not_evaluated(
                resource, "Field 'configuration.publicly_accessible' is not a boolean value."
            )
        if val is True:
            return self.make_finding(
                resource,
                description="Managed database instance is configured with public network accessibility enabled.",
                evidence=[{"field": "configuration.publicly_accessible", "observed": True, "expected": False}],
                impact="Direct public endpoint exposure increases the risk of credential attacks and unauthorized data extraction.",
                remediation=[
                    "Disable public accessibility and deploy the database inside isolated private subnets.",
                    "Use private endpoints/VPC peering and require IAM authentication plus TLS.",
                ],
            )
        return self.no_finding(resource, "Database is not publicly accessible.")


class DatabaseEncryptionDisabledRule(BaseRule):
    rule_id = "DATA-002"
    title = "Database encryption at rest is disabled"
    category = "Data"
    severity = Severity.HIGH
    severity_rationale = "Unencrypted database storage exposes sensitive records if underlying snapshots or disks are accessed."
    description = "Checks whether managed database storage encryption at rest is disabled."
    applicable_resource_types = ("database_instance",)
    required_fields = ("configuration.encryption_at_rest",)

    def evaluate(self, resource: NormalizedResource, policy: AuditPolicyConfig) -> RuleEvaluation:
        cfg = resource.configuration
        if "encryption_at_rest" not in cfg:
            return self.not_evaluated(
                resource, "Missing 'configuration.encryption_at_rest' field; encryption state unknown."
            )
        val = cfg.get("encryption_at_rest")
        if not isinstance(val, bool):
            return self.not_evaluated(
                resource, "Field 'configuration.encryption_at_rest' is not a boolean value."
            )
        if val is False:
            return self.make_finding(
                resource,
                description="Encryption at rest is explicitly disabled for this managed database instance.",
                evidence=[{"field": "configuration.encryption_at_rest", "observed": False, "expected": True}],
                impact="Database files, automated backups, and snapshots are stored without cryptographic protection.",
                remediation=[
                    "Enable encryption at rest using provider-managed or customer-managed encryption keys.",
                    "Note: many providers require creating an encrypted snapshot/restore copy to encrypt existing instances.",
                ],
            )
        return self.no_finding(resource, "Database encryption at rest is enabled.")


class ComputePublicIpExposureRule(BaseRule):
    rule_id = "COMP-001"
    title = "Compute instance has public IP exposure"
    category = "Compute"
    severity = Severity.MEDIUM
    severity_rationale = "Direct public IPs on compute instances expand perimeter attack surface beyond managed load balancers."
    description = "Flags compute instances assigned a public IP when policy disallows direct public exposure."
    applicable_resource_types = ("compute_instance",)
    required_fields = ("configuration.public_ip_assigned | configuration.public_ip",)

    def evaluate(self, resource: NormalizedResource, policy: AuditPolicyConfig) -> RuleEvaluation:
        if policy.comp_allow_public_ip:
            return self.not_evaluated(
                resource, "Policy allows public IP assignment on compute instances (COMP_ALLOW_PUBLIC_IP=true)."
            )
        cfg = resource.configuration
        if "public_ip_assigned" not in cfg and "public_ip" not in cfg:
            return self.not_evaluated(
                resource, "Missing public IP metadata ('public_ip_assigned' or 'public_ip')."
            )
        assigned = cfg.get("public_ip_assigned")
        public_ip = cfg.get("public_ip")
        is_exposed = assigned is True or (isinstance(public_ip, str) and bool(public_ip.strip()))
        if is_exposed:
            observed = public_ip if isinstance(public_ip, str) and public_ip.strip() else True
            field = "configuration.public_ip" if public_ip else "configuration.public_ip_assigned"
            return self.make_finding(
                resource,
                description="Compute instance has a public IP assigned contrary to internal-only compute policy.",
                evidence=[{"field": field, "observed": observed, "expected": "No direct public IP"}],
                impact="Workloads with direct public IPs bypass centralized WAF/load-balancer inspection and increase exposure.",
                remediation=[
                    "Move internal compute instances to private subnets without public IPs.",
                    "Route inbound traffic through a load balancer/reverse proxy and outbound traffic through NAT.",
                ],
                confidence="medium",
            )
        return self.no_finding(resource, "Compute instance has no public IP assigned.")


class AuditLoggingDisabledRule(BaseRule):
    rule_id = "LOG-001"
    title = "Cloud audit logging is disabled or inactive"
    category = "Logging"
    severity = Severity.HIGH
    severity_rationale = "Without active audit trails, security incidents and unauthorized changes cannot be detected or investigated."
    description = "Checks whether control-plane cloud audit logging is explicitly disabled."
    applicable_resource_types = ("logging_config",)
    required_fields = ("configuration.enabled",)

    def evaluate(self, resource: NormalizedResource, policy: AuditPolicyConfig) -> RuleEvaluation:
        cfg = resource.configuration
        if "enabled" not in cfg:
            return self.not_evaluated(
                resource, "Missing 'configuration.enabled' field in logging configuration snapshot."
            )
        val = cfg.get("enabled")
        if not isinstance(val, bool):
            return self.not_evaluated(
                resource, "Field 'configuration.enabled' is not a boolean value."
            )
        if val is False:
            return self.make_finding(
                resource,
                description="Cloud audit trail / activity logging is explicitly disabled.",
                evidence=[{"field": "configuration.enabled", "observed": False, "expected": True}],
                impact="Account compromise, privilege escalation, and resource tampering will not generate reliable audit records.",
                remediation=[
                    "Enable multi-region/organization-wide control-plane audit logging immediately.",
                    "Deliver logs to immutable, access-restricted storage with alerting for log-disabling events.",
                ],
            )
        return self.no_finding(resource, "Cloud audit logging is enabled.")


DATA_COMPUTE_LOG_RULES: list[BaseRule] = [
    PublicDatabaseInstanceRule(),
    DatabaseEncryptionDisabledRule(),
    ComputePublicIpExposureRule(),
    AuditLoggingDisabledRule(),
]
