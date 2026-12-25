"""Rule registry preventing duplicate rule IDs and supporting enablement filtering."""

from __future__ import annotations

from app.engine.rules.base import BaseRule
from app.engine.rules.data_compute_log import DATA_COMPUTE_LOG_RULES
from app.engine.rules.iam import IAM_RULES
from app.engine.rules.network import NETWORK_RULES
from app.engine.rules.storage import STORAGE_RULES


class DuplicateRuleError(ValueError):
    """Raised when attempting to register a rule with an already-registered ID."""


class RuleRegistry:
    """In-memory deterministic catalogue of detection rules."""

    def __init__(self) -> None:
        self._rules: dict[str, BaseRule] = {}

    def register(self, rule: BaseRule) -> None:
        if rule.rule_id in self._rules:
            raise DuplicateRuleError(f"Duplicate rule ID detected: {rule.rule_id}")
        self._rules[rule.rule_id] = rule

    def register_many(self, rules: list[BaseRule]) -> None:
        for rule in rules:
            self.register(rule)

    def get(self, rule_id: str) -> BaseRule | None:
        return self._rules.get(rule_id)

    def list_rules(self, *, enabled_only: bool = True) -> list[BaseRule]:
        rules = list(self._rules.values())
        if enabled_only:
            rules = [r for r in rules if r.enabled]
        return sorted(rules, key=lambda r: r.rule_id)


def build_default_registry() -> RuleRegistry:
    """Construct the default CloudGuard Audit rule registry (18 rules)."""
    registry = RuleRegistry()
    registry.register_many(STORAGE_RULES)
    registry.register_many(IAM_RULES)
    registry.register_many(NETWORK_RULES)
    registry.register_many(DATA_COMPUTE_LOG_RULES)
    return registry
