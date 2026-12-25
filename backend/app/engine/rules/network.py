"""Network firewall and security group rules (NET-001 through NET-004)."""

from __future__ import annotations

from typing import Any

from app.engine.rules.base import AuditPolicyConfig, BaseRule, RuleEvaluation
from app.engine.severity import Severity
from app.schemas.resource import NormalizedResource

_PUBLIC_CIDRS = {"0.0.0.0/0", "::/0", "*", "internet", "any"}
_MANAGEMENT_PORTS = {22: "SSH", 23: "Telnet", 3389: "RDP", 5985: "WinRM HTTP", 5986: "WinRM HTTPS"}
_DATABASE_PORTS = {
    1433: "SQL Server",
    1521: "Oracle DB",
    3306: "MySQL/MariaDB",
    5432: "PostgreSQL",
    6379: "Redis",
    9200: "Elasticsearch",
    27017: "MongoDB",
}


def _rule_covers_port(rule: dict[str, Any], target_port: int) -> bool:
    protocol = str(rule.get("protocol", "")).lower()
    if protocol in {"-1", "all", "any"}:
        return True
    if rule.get("port_range") in {"*", "all", "0-65535", "1-65535"}:
        return True
    from_port = rule.get("from_port")
    to_port = rule.get("to_port", from_port)
    if isinstance(from_port, int) and isinstance(to_port, int):
        return from_port <= target_port <= to_port
    if isinstance(rule.get("port"), int):
        return rule["port"] == target_port
    return False


def _is_all_ports(rule: dict[str, Any]) -> bool:
    protocol = str(rule.get("protocol", "")).lower()
    if protocol in {"-1", "all", "any"}:
        return True
    if str(rule.get("port_range", "")).lower() in {"*", "all", "0-65535", "1-65535"}:
        return True
    fp, tp = rule.get("from_port"), rule.get("to_port")
    if isinstance(fp, int) and isinstance(tp, int) and fp <= 1 and tp >= 65535:
        return True
    return False


def _extract_public_cidrs(rule: dict[str, Any], field: str) -> list[str]:
    raw = rule.get(field)
    if isinstance(raw, str):
        candidates = [raw]
    elif isinstance(raw, list):
        candidates = [str(c) for c in raw]
    else:
        return []
    return [c for c in candidates if c.strip().lower() in _PUBLIC_CIDRS]


def _is_allow_rule(rule: dict[str, Any]) -> bool:
    return str(rule.get("action", "allow")).lower() == "allow"


class PublicManagementPortRule(BaseRule):
    rule_id = "NET-001"
    title = "Management port is open to the public internet"
    category = "Network"
    severity = Severity.HIGH
    severity_rationale = "Exposed SSH/RDP/WinRM ports attract automated brute-force attacks and exploit scanning."
    description = "Checks inbound firewall/security group rules for management ports open to 0.0.0.0/0 or ::/0."
    applicable_resource_types = ("network_rule",)
    required_fields = ("configuration.ingress_rules",)

    def evaluate(self, resource: NormalizedResource, policy: AuditPolicyConfig) -> RuleEvaluation:
        rules = resource.configuration.get("ingress_rules")
        if not isinstance(rules, list):
            return self.not_evaluated(
                resource, "Missing 'configuration.ingress_rules' list in snapshot."
            )
        hits: list[dict[str, Any]] = []
        for idx, rule in enumerate(rules):
            if not isinstance(rule, dict) or not _is_allow_rule(rule):
                continue
            pub_cidrs = _extract_public_cidrs(rule, "source_cidrs") or _extract_public_cidrs(rule, "cidr")
            if not pub_cidrs:
                continue
            for port, label in _MANAGEMENT_PORTS.items():
                if _rule_covers_port(rule, port):
                    hits.append(
                        {"rule_index": idx, "port": port, "service": label, "source_cidrs": pub_cidrs}
                    )
        if hits:
            return self.make_finding(
                resource,
                description="Inbound rule exposes remote management port(s) directly to the public internet.",
                evidence=[
                    {"field": "configuration.ingress_rules", "observed": hits, "expected": "Restricted corporate/VPN CIDR or bastion access"}
                ],
                impact="Attack surface is exposed to credential stuffing, brute force, and remote code execution exploits.",
                remediation=[
                    "Restrict management ingress to trusted corporate/VPN IP ranges.",
                    "Prefer identity-aware proxies or managed session brokers (SSM Session Manager, Azure Bastion, IAP) instead of public ports.",
                ],
            )
        return self.no_finding(resource, "No management ports exposed to public CIDRs.")


class PublicDatabasePortRule(BaseRule):
    rule_id = "NET-002"
    title = "Database port is open to the public internet"
    category = "Network"
    severity = Severity.CRITICAL
    severity_rationale = "Directly exposed database ports enable brute force, exploit abuse, and mass data exfiltration."
    description = "Checks inbound rules for common database ports open to 0.0.0.0/0 or ::/0."
    applicable_resource_types = ("network_rule",)
    required_fields = ("configuration.ingress_rules",)

    def evaluate(self, resource: NormalizedResource, policy: AuditPolicyConfig) -> RuleEvaluation:
        rules = resource.configuration.get("ingress_rules")
        if not isinstance(rules, list):
            return self.not_evaluated(
                resource, "Missing 'configuration.ingress_rules' list in snapshot."
            )
        hits: list[dict[str, Any]] = []
        for idx, rule in enumerate(rules):
            if not isinstance(rule, dict) or not _is_allow_rule(rule):
                continue
            pub_cidrs = _extract_public_cidrs(rule, "source_cidrs") or _extract_public_cidrs(rule, "cidr")
            if not pub_cidrs:
                continue
            for port, label in _DATABASE_PORTS.items():
                if _rule_covers_port(rule, port):
                    hits.append(
                        {"rule_index": idx, "port": port, "service": label, "source_cidrs": pub_cidrs}
                    )
        if hits:
            return self.make_finding(
                resource,
                description="Inbound rule exposes database service port(s) to the public internet.",
                evidence=[
                    {"field": "configuration.ingress_rules", "observed": hits, "expected": "Private subnet / application security group reference only"}
                ],
                impact="Unauthenticated internet attackers can target database engines directly, risking severe data breaches.",
                remediation=[
                    "Remove public CIDR ingress rules on database ports immediately.",
                    "Allow connections strictly from designated application security groups or private subnets.",
                    "Enable private endpoints and enforce encrypted TLS database connections.",
                ],
            )
        return self.no_finding(resource, "No database ports exposed to public CIDRs.")


class UnrestrictedAllPortsIngressRule(BaseRule):
    rule_id = "NET-003"
    title = "Inbound rule allows all ports from the public internet"
    category = "Network"
    severity = Severity.CRITICAL
    severity_rationale = "Allowing all protocols/ports from 0.0.0.0/0 or ::/0 completely bypasses network segmentation."
    description = "Checks inbound firewall rules allowing all ports/protocols from public internet CIDRs."
    applicable_resource_types = ("network_rule",)
    required_fields = ("configuration.ingress_rules",)

    def evaluate(self, resource: NormalizedResource, policy: AuditPolicyConfig) -> RuleEvaluation:
        rules = resource.configuration.get("ingress_rules")
        if not isinstance(rules, list):
            return self.not_evaluated(
                resource, "Missing 'configuration.ingress_rules' list in snapshot."
            )
        hits: list[dict[str, Any]] = []
        for idx, rule in enumerate(rules):
            if not isinstance(rule, dict) or not _is_allow_rule(rule):
                continue
            pub_cidrs = _extract_public_cidrs(rule, "source_cidrs") or _extract_public_cidrs(rule, "cidr")
            if pub_cidrs and _is_all_ports(rule):
                hits.append(
                    {
                        "rule_index": idx,
                        "protocol": rule.get("protocol"),
                        "from_port": rule.get("from_port"),
                        "to_port": rule.get("to_port"),
                        "source_cidrs": pub_cidrs,
                    }
                )
        if hits:
            return self.make_finding(
                resource,
                description="Inbound firewall rule permits all ports/protocols from 0.0.0.0/0 or ::/0.",
                evidence=[
                    {"field": "configuration.ingress_rules", "observed": hits, "expected": "Explicit minimal ports and source CIDRs"}
                ],
                impact="Every listening service on attached workloads becomes reachable from the internet.",
                remediation=[
                    "Delete or tighten the wildcard ingress rule to allow only explicitly required ports and protocols.",
                    "Scope source IP ranges to trusted clients or place services behind a managed load balancer/WAF.",
                ],
            )
        return self.no_finding(resource, "No unrestricted all-ports inbound rules found.")


class BroadOutboundAccessRule(BaseRule):
    rule_id = "NET-004"
    title = "Broad outbound egress access permitted"
    category = "Network"
    severity = Severity.INFO
    severity_rationale = "Unrestricted egress is common by default but reduces containment during post-exploitation/data exfiltration."
    description = "Checks outbound rules permitting all ports/protocols to 0.0.0.0/0 or ::/0."
    applicable_resource_types = ("network_rule",)
    required_fields = ("configuration.egress_rules",)

    def evaluate(self, resource: NormalizedResource, policy: AuditPolicyConfig) -> RuleEvaluation:
        rules = resource.configuration.get("egress_rules")
        if not isinstance(rules, list):
            return self.not_evaluated(
                resource, "Missing 'configuration.egress_rules' list in snapshot."
            )
        hits: list[dict[str, Any]] = []
        for idx, rule in enumerate(rules):
            if not isinstance(rule, dict) or not _is_allow_rule(rule):
                continue
            pub_cidrs = _extract_public_cidrs(rule, "destination_cidrs") or _extract_public_cidrs(rule, "cidr")
            if pub_cidrs and _is_all_ports(rule):
                hits.append(
                    {
                        "rule_index": idx,
                        "protocol": rule.get("protocol"),
                        "destination_cidrs": pub_cidrs,
                    }
                )
        if hits:
            return self.make_finding(
                resource,
                description="Outbound rule allows unrestricted egress across all ports to the public internet.",
                evidence=[
                    {"field": "configuration.egress_rules", "observed": hits, "expected": "Scoped egress destinations/ports where feasible"}
                ],
                impact="Compromised workloads may freely initiate command-and-control connections or exfiltrate data.",
                remediation=[
                    "For sensitive workloads, restrict egress to required HTTPS endpoints, VPC endpoints, or NAT gateways with allowlists.",
                    "Monitor outbound flow logs for unexpected destinations.",
                ],
                confidence="medium",
            )
        return self.no_finding(resource, "No broad all-ports public egress rule detected.")


NETWORK_RULES: list[BaseRule] = [
    PublicManagementPortRule(),
    PublicDatabasePortRule(),
    UnrestrictedAllPortsIngressRule(),
    BroadOutboundAccessRule(),
]
