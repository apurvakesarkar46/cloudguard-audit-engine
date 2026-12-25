"""Deterministic audit runner that executes registered rules safely."""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import UTC, datetime

from app.engine.registry import RuleRegistry
from app.engine.rules.base import AuditPolicyConfig, FindingPayload, RuleEvaluation
from app.engine.severity import SEVERITY_ORDER, empty_severity_counts
from app.schemas.resource import NormalizedResource

logger = logging.getLogger(__name__)


@dataclass
class AuditExecutionResult:
    """Aggregated outcome of running all applicable rules on a set of resources."""

    started_at: datetime
    completed_at: datetime
    resources_received: int
    resources_evaluated: int
    rules_evaluated: int
    findings: list[FindingPayload] = field(default_factory=list)
    evaluation_notes: list[RuleEvaluation] = field(default_factory=list)
    no_finding_count: int = 0
    not_evaluated_count: int = 0
    error_count: int = 0
    severity_counts: dict[str, int] = field(default_factory=empty_severity_counts)
    warnings: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


class AuditRunner:
    """Executes all enabled registry rules against normalized cloud resources."""

    def __init__(self, registry: RuleRegistry, policy: AuditPolicyConfig | None = None) -> None:
        self.registry = registry
        self.policy = policy or AuditPolicyConfig()

    def run(
        self,
        resources: list[NormalizedResource],
        *,
        initial_warnings: list[str] | None = None,
    ) -> AuditExecutionResult:
        started_at = datetime.now(UTC)
        rules = self.registry.list_rules(enabled_only=True)

        result = AuditExecutionResult(
            started_at=started_at,
            completed_at=started_at,
            resources_received=len(resources),
            resources_evaluated=0,
            rules_evaluated=0,
            warnings=list(initial_warnings or []),
        )

        for resource in resources:
            applicable_any = False
            for rule in rules:
                if not rule.applies_to(resource):
                    continue
                applicable_any = True
                result.rules_evaluated += 1
                try:
                    evaluation = rule.evaluate(resource, self.policy)
                except Exception as exc:
                    # Never silently hide rule failures; record error and continue safely.
                    logger.exception("Rule %s failed on resource %s", rule.rule_id, resource.resource_id)
                    err_msg = f"Rule {rule.rule_id} failed on '{resource.resource_id}': {type(exc).__name__}"
                    result.error_count += 1
                    result.errors.append(err_msg)
                    result.evaluation_notes.append(
                        RuleEvaluation(
                            rule_id=rule.rule_id,
                            resource_id=resource.resource_id,
                            resource_name=resource.name,
                            outcome="error",
                            reason=err_msg,
                        )
                    )
                    continue

                if evaluation.outcome == "finding" and evaluation.finding is not None:
                    result.findings.append(evaluation.finding)
                    sev = evaluation.finding.severity
                    result.severity_counts[sev] = result.severity_counts.get(sev, 0) + 1
                elif evaluation.outcome == "not_evaluated":
                    result.not_evaluated_count += 1
                    result.evaluation_notes.append(evaluation)
                elif evaluation.outcome == "no_finding":
                    result.no_finding_count += 1
                elif evaluation.outcome == "error":
                    result.error_count += 1
                    result.errors.append(evaluation.reason)
                    result.evaluation_notes.append(evaluation)

            if applicable_any:
                result.resources_evaluated += 1
            else:
                result.warnings.append(
                    f"No rules applied to resource '{resource.resource_id}' ({resource.resource_type})."
                )

        # Deterministic ordering: highest severity, then rule_id, then resource_id.
        result.findings.sort(
            key=lambda f: (SEVERITY_ORDER.get(f.severity, 99), f.rule_id, f.resource_id)
        )
        result.completed_at = datetime.now(UTC)
        return result
