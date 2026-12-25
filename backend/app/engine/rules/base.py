"""Base interfaces for deterministic cloud security detection rules."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any

from app.core.security import stable_fingerprint
from app.engine.severity import Severity
from app.schemas.resource import NormalizedResource


@dataclass(frozen=True)
class AuditPolicyConfig:
    """Configurable policy thresholds passed to rules at evaluation time."""

    iam_max_access_key_age_days: int = 90
    comp_allow_public_ip: bool = False


@dataclass
class FindingPayload:
    """Normalized finding produced by a rule evaluation."""

    rule_id: str
    title: str
    severity: str
    provider: str
    resource_id: str
    resource_name: str
    resource_type: str
    region: str
    category: str
    description: str
    rationale: str
    evidence: list[dict[str, Any]]
    impact: str
    remediation: list[str]
    confidence: str = "high"
    status: str = "open"
    fingerprint: str = field(init=False)

    def __post_init__(self) -> None:
        self.fingerprint = stable_fingerprint(self.rule_id, self.provider, self.resource_id)


@dataclass
class RuleEvaluation:
    """Outcome of applying a single rule to a single resource."""

    rule_id: str
    resource_id: str
    resource_name: str
    outcome: str  # "finding" | "no_finding" | "not_evaluated" | "error"
    reason: str = ""
    finding: FindingPayload | None = None


class BaseRule(ABC):
    """Abstract base class implemented by every CloudGuard detection rule."""

    rule_id: str
    title: str
    category: str
    severity: Severity
    severity_rationale: str
    description: str
    applicable_resource_types: tuple[str, ...]
    required_fields: tuple[str, ...] = ()
    enabled: bool = True

    def applies_to(self, resource: NormalizedResource) -> bool:
        return resource.resource_type in self.applicable_resource_types

    def make_finding(
        self,
        resource: NormalizedResource,
        *,
        description: str,
        evidence: list[dict[str, Any]],
        impact: str,
        remediation: list[str],
        rationale: str = "",
        confidence: str = "high",
        severity_override: Severity | None = None,
    ) -> RuleEvaluation:
        sev = (severity_override or self.severity).value
        return RuleEvaluation(
            rule_id=self.rule_id,
            resource_id=resource.resource_id,
            resource_name=resource.name,
            outcome="finding",
            reason=description,
            finding=FindingPayload(
                rule_id=self.rule_id,
                title=self.title,
                severity=sev,
                provider=resource.provider,
                resource_id=resource.resource_id,
                resource_name=resource.name,
                resource_type=resource.resource_type,
                region=resource.region,
                category=self.category,
                description=description,
                rationale=rationale or self.severity_rationale,
                evidence=evidence,
                impact=impact,
                remediation=remediation,
                confidence=confidence,
            ),
        )

    def no_finding(self, resource: NormalizedResource, reason: str = "") -> RuleEvaluation:
        return RuleEvaluation(
            rule_id=self.rule_id,
            resource_id=resource.resource_id,
            resource_name=resource.name,
            outcome="no_finding",
            reason=reason or "Configuration meets rule baseline.",
        )

    def not_evaluated(self, resource: NormalizedResource, reason: str) -> RuleEvaluation:
        return RuleEvaluation(
            rule_id=self.rule_id,
            resource_id=resource.resource_id,
            resource_name=resource.name,
            outcome="not_evaluated",
            reason=reason,
        )

    @abstractmethod
    def evaluate(
        self,
        resource: NormalizedResource,
        policy: AuditPolicyConfig,
    ) -> RuleEvaluation:
        """Evaluate the rule deterministically against a normalized resource."""
