"""Identity and Access Management rules (IAM-001 through IAM-005)."""

from __future__ import annotations

from typing import Any

from app.engine.rules.base import AuditPolicyConfig, BaseRule, RuleEvaluation
from app.engine.severity import Severity
from app.schemas.resource import NormalizedResource

_BROAD_PRINCIPALS = {"*", "allusers", "allauthenticatedusers", "public", "everyone", "0.0.0.0/0"}


def _as_list(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [str(v) for v in value]
    return []


class WildcardAdminPermissionsRule(BaseRule):
    rule_id = "IAM-001"
    title = "Wildcard administrative permissions detected"
    category = "Identity & Access"
    severity = Severity.CRITICAL
    severity_rationale = "Full wildcard actions across broad resources grant unrestricted administrative takeover capability."
    description = "Checks IAM policies/roles/users for statements combining '*' actions with broad resource scope."
    applicable_resource_types = ("iam_policy", "iam_role", "iam_user")
    required_fields = ("configuration.permissions | configuration.statements",)

    def evaluate(self, resource: NormalizedResource, policy: AuditPolicyConfig) -> RuleEvaluation:
        cfg = resource.configuration
        statements = cfg.get("statements")
        if statements is None and "wildcard_admin" not in cfg and "actions" not in cfg:
            return self.not_evaluated(
                resource, "Snapshot lacks IAM statements/actions metadata for permission analysis."
            )

        if isinstance(cfg.get("wildcard_admin"), bool):
            if cfg["wildcard_admin"]:
                return self.make_finding(
                    resource,
                    description="Resource is flagged with wildcard administrative permissions ('*' on broad scope).",
                    evidence=[{"field": "configuration.wildcard_admin", "observed": True, "expected": False}],
                    impact="Compromise of this identity could lead to full account or subscription takeover.",
                    remediation=[
                        "Replace wildcard ('*') actions and resources with least-privilege, service-specific permissions.",
                        "Use permission boundaries or organization-level guardrails to restrict maximum effective access.",
                        "Require just-in-time elevation and approval for administrative tasks.",
                    ],
                )
            return self.no_finding(resource, "No wildcard administrative flag set.")

        matched_statements: list[dict[str, Any]] = []
        if isinstance(statements, list):
            for idx, stmt in enumerate(statements):
                if not isinstance(stmt, dict):
                    continue
                effect = str(stmt.get("effect", "allow")).lower()
                if effect != "allow":
                    continue
                actions = [a.strip() for a in _as_list(stmt.get("actions"))]
                resources = [r.strip() for r in _as_list(stmt.get("resources"))]
                has_wild_action = any(a in {"*", "*:*"} for a in actions)
                has_wild_resource = any(r in {"*", "/*", "all"} for r in resources)
                if has_wild_action and has_wild_resource:
                    matched_statements.append(
                        {"statement_index": idx, "actions": actions, "resources": resources}
                    )
        else:
            actions = [a.strip() for a in _as_list(cfg.get("actions"))]
            resources = [r.strip() for r in _as_list(cfg.get("resources"))]
            if any(a in {"*", "*:*"} for a in actions) and any(r in {"*", "/*", "all"} for r in resources):
                matched_statements.append({"actions": actions, "resources": resources})

        if matched_statements:
            return self.make_finding(
                resource,
                description="Identity policy grants Allow permissions with wildcard actions ('*') on wildcard resources.",
                evidence=[
                    {"field": "configuration.statements", "observed": matched_statements, "expected": "Scoped actions and resources"}
                ],
                impact="A compromised principal holding this policy can read, modify, or delete any cloud resource.",
                remediation=[
                    "Audit recent API activity to determine the minimum actions actually used.",
                    "Replace '*' actions and '*' resources with explicit resource ARNs/IDs and scoped actions.",
                    "Separate break-glass administrative roles from day-to-day operational identities.",
                ],
            )
        return self.no_finding(resource, "No wildcard administrative Allow statements found.")


class BroadAssumableRoleRule(BaseRule):
    rule_id = "IAM-002"
    title = "Privileged role is assumable by an overly broad or public principal"
    category = "Identity & Access"
    severity = Severity.HIGH
    severity_rationale = "Broad trust policies allow untrusted or external principals to assume privileged roles."
    description = "Checks IAM role trust policies for public or wildcard assumable principals."
    applicable_resource_types = ("iam_role",)
    required_fields = ("configuration.trusted_principals",)

    def evaluate(self, resource: NormalizedResource, policy: AuditPolicyConfig) -> RuleEvaluation:
        cfg = resource.configuration
        if "trusted_principals" not in cfg:
            return self.not_evaluated(
                resource, "Missing 'configuration.trusted_principals' metadata for trust policy review."
            )
        principals = _as_list(cfg.get("trusted_principals"))
        broad_hits = [p for p in principals if p.strip().lower() in _BROAD_PRINCIPALS]
        if broad_hits:
            return self.make_finding(
                resource,
                description="Role trust policy allows overly broad or public principal(s) to assume the role.",
                evidence=[
                    {
                        "field": "configuration.trusted_principals",
                        "observed": broad_hits,
                        "expected": "Explicit account/service/principal identifiers",
                    }
                ],
                impact="External or unintended principals could impersonate this role and inherit its permissions.",
                remediation=[
                    "Restrict the trust policy to specific account IDs, service principals, or federated identity conditions.",
                    "Require ExternalId or MFA conditions for cross-account or human role assumption.",
                ],
            )
        return self.no_finding(resource, "Role trust policy is scoped to specific principals.")


class LongLivedAccessKeyRule(BaseRule):
    rule_id = "IAM-003"
    title = "Access key or credential age exceeds policy threshold"
    category = "Identity & Access"
    severity = Severity.MEDIUM
    severity_rationale = "Long-lived static credentials increase the window of exposure if leaked or compromised."
    description = "Flags IAM credentials whose age exceeds the configured maximum rotation threshold."
    applicable_resource_types = ("iam_user", "iam_role")
    required_fields = ("configuration.access_key_age_days",)

    def evaluate(self, resource: NormalizedResource, policy: AuditPolicyConfig) -> RuleEvaluation:
        cfg = resource.configuration
        if "access_key_age_days" not in cfg:
            return self.not_evaluated(
                resource, "Missing 'configuration.access_key_age_days' metadata in snapshot."
            )
        age = cfg.get("access_key_age_days")
        if not isinstance(age, int | float) or isinstance(age, bool) or age < 0:
            return self.not_evaluated(
                resource, "Field 'configuration.access_key_age_days' must be a non-negative number."
            )
        threshold = policy.iam_max_access_key_age_days
        if age > threshold:
            return self.make_finding(
                resource,
                description=(
                    f"Access key age ({int(age)} days) exceeds the configured maximum "
                    f"policy threshold of {threshold} days."
                ),
                evidence=[
                    {
                        "field": "configuration.access_key_age_days",
                        "observed": int(age),
                        "expected": f"<= {threshold}",
                    }
                ],
                impact="Unrotated static credentials expand the exposure window if accidentally committed or leaked.",
                remediation=[
                    "Rotate the access key and deactivate/delete the aged key once consumers migrate.",
                    "Prefer short-lived federated tokens, IAM roles, or workload identities over static keys.",
                    f"Enforce automated rotation policies within {threshold} days.",
                ],
            )
        return self.no_finding(
            resource, f"Access key age ({int(age)} days) is within the {threshold}-day threshold."
        )


class PrivilegedUserMissingMfaRule(BaseRule):
    rule_id = "IAM-004"
    title = "MFA is not enabled for privileged human identity"
    category = "Identity & Access"
    severity = Severity.HIGH
    severity_rationale = "Single-factor privileged accounts are vulnerable to phishing and credential stuffing."
    description = "Checks whether privileged human identities have multi-factor authentication enabled."
    applicable_resource_types = ("iam_user",)
    required_fields = ("configuration.mfa_enabled", "configuration.is_privileged")

    def evaluate(self, resource: NormalizedResource, policy: AuditPolicyConfig) -> RuleEvaluation:
        cfg = resource.configuration
        if "mfa_enabled" not in cfg:
            return self.not_evaluated(
                resource, "Missing 'configuration.mfa_enabled' field in snapshot."
            )
        mfa_enabled = cfg.get("mfa_enabled")
        if not isinstance(mfa_enabled, bool):
            return self.not_evaluated(
                resource, "Field 'configuration.mfa_enabled' is not a boolean value."
            )
        is_privileged = cfg.get("is_privileged", True)
        if not isinstance(is_privileged, bool):
            return self.not_evaluated(
                resource, "Field 'configuration.is_privileged' is not a boolean value."
            )
        if not is_privileged:
            return self.no_finding(resource, "Identity is not marked privileged.")
        if mfa_enabled is False:
            return self.make_finding(
                resource,
                description="Multi-factor authentication (MFA) is disabled for this privileged human identity.",
                evidence=[
                    {"field": "configuration.mfa_enabled", "observed": False, "expected": True},
                    {"field": "configuration.is_privileged", "observed": True, "expected": True},
                ],
                impact="Compromise of a single password could grant immediate privileged access.",
                remediation=[
                    "Enable phishing-resistant MFA (FIDO2/hardware security key or authenticator app) immediately.",
                    "Apply conditional access or IAM policies requiring MFA for console and privileged API calls.",
                ],
            )
        return self.no_finding(resource, "MFA is enabled for this privileged identity.")


class UnusedPrivilegedRoleRule(BaseRule):
    rule_id = "IAM-005"
    title = "Unused or unattached privileged role detected"
    category = "Identity & Access"
    severity = Severity.LOW
    severity_rationale = "Dormant privileged roles enlarge the attack surface without active operational need."
    description = "Flags privileged roles that appear unused or unattached when usage metadata is supplied."
    applicable_resource_types = ("iam_role",)
    required_fields = ("configuration.is_privileged", "configuration.last_used_days_ago | configuration.attached")

    def evaluate(self, resource: NormalizedResource, policy: AuditPolicyConfig) -> RuleEvaluation:
        cfg = resource.configuration
        if "is_privileged" not in cfg:
            return self.not_evaluated(
                resource, "Missing 'configuration.is_privileged' field for unused-role assessment."
            )
        if cfg.get("is_privileged") is not True:
            return self.no_finding(resource, "Role is not marked privileged.")

        has_last_used = "last_used_days_ago" in cfg and isinstance(cfg["last_used_days_ago"], int | float) and not isinstance(cfg["last_used_days_ago"], bool)
        has_attached = "attached" in cfg and isinstance(cfg["attached"], bool)

        if not has_last_used and not has_attached:
            return self.not_evaluated(
                resource, "Snapshot lacks reliable usage metadata (last_used_days_ago or attached)."
            )

        evidence: list[dict[str, Any]] = []
        if has_attached and cfg["attached"] is False:
            evidence.append({"field": "configuration.attached", "observed": False, "expected": True})
        if has_last_used and cfg["last_used_days_ago"] > 90:
            evidence.append(
                {
                    "field": "configuration.last_used_days_ago",
                    "observed": int(cfg["last_used_days_ago"]),
                    "expected": "<= 90",
                }
            )

        if evidence:
            return self.make_finding(
                resource,
                description="Privileged role appears unused or unattached based on supplied usage metadata.",
                evidence=evidence,
                impact="Stale privileged roles can be silently hijacked or misassigned without routine monitoring.",
                remediation=[
                    "Verify with application owners whether this role is still required (including break-glass plans).",
                    "Archive/remove unused roles or strip excessive permissions if kept for recovery.",
                ],
                confidence="medium",
            )
        return self.no_finding(resource, "Privileged role shows active usage/attachment.")


IAM_RULES: list[BaseRule] = [
    WildcardAdminPermissionsRule(),
    BroadAssumableRoleRule(),
    LongLivedAccessKeyRule(),
    PrivilegedUserMissingMfaRule(),
    UnusedPrivilegedRoleRule(),
]
