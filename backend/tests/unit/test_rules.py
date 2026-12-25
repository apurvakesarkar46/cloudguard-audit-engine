"""Unit tests covering every detection rule (positive, negative, missing-field, boundary)."""

from __future__ import annotations

import pytest

from app.engine.registry import DuplicateRuleError, build_default_registry
from app.engine.rules.base import AuditPolicyConfig
from app.schemas.resource import NormalizedResource

REGISTRY = build_default_registry()
POLICY = AuditPolicyConfig(iam_max_access_key_age_days=90, comp_allow_public_ip=False)


def _res(resource_type: str, config: dict, resource_id: str = "res-01", provider: str = "aws") -> NormalizedResource:
    return NormalizedResource(
        provider=provider,  # type: ignore[arg-type]
        account_id="test-acct",
        resource_id=resource_id,
        resource_type=resource_type,  # type: ignore[arg-type]
        name=resource_id,
        region="ap-south-1",
        configuration=config,
    )


def _eval(rule_id: str, resource: NormalizedResource, policy: AuditPolicyConfig = POLICY):
    rule = REGISTRY.get(rule_id)
    assert rule is not None, f"Rule {rule_id} missing"
    return rule.evaluate(resource, policy)


def test_registry_has_18_unique_rules_and_rejects_duplicates():
    rules = REGISTRY.list_rules()
    assert len(rules) == 18
    with pytest.raises(DuplicateRuleError):
        REGISTRY.register(rules[0])


@pytest.mark.parametrize(
    ("rule_id", "field", "bad_val", "good_val"),
    [
        ("STOR-001", "public_access", True, False),
        ("STOR-002", "anonymous_read", True, False),
        ("STOR-003", "anonymous_write", True, False),
        ("STOR-004", "encryption_at_rest", False, True),
        ("STOR-005", "access_logging", False, True),
    ],
)
def test_storage_rules_positive_negative_and_missing(rule_id, field, bad_val, good_val):
    assert _eval(rule_id, _res("storage_bucket", {field: bad_val})).outcome == "finding"
    assert _eval(rule_id, _res("storage_bucket", {field: good_val})).outcome == "no_finding"
    assert _eval(rule_id, _res("storage_bucket", {})).outcome == "not_evaluated"
    assert _eval(rule_id, _res("storage_bucket", {field: "yes"})).outcome == "not_evaluated"


def test_iam_001_wildcard_admin():
    bad = _res("iam_policy", {"statements": [{"effect": "Allow", "actions": ["*"], "resources": ["*"]}]})
    assert _eval("IAM-001", bad).outcome == "finding"
    good = _res("iam_policy", {"statements": [{"effect": "Allow", "actions": ["s3:GetObject"], "resources": ["arn:aws:s3:::b/*"]}]})
    assert _eval("IAM-001", good).outcome == "no_finding"
    assert _eval("IAM-001", _res("iam_policy", {})).outcome == "not_evaluated"


def test_iam_002_broad_role_trust():
    assert _eval("IAM-002", _res("iam_role", {"trusted_principals": ["*"]})).outcome == "finding"
    assert _eval("IAM-002", _res("iam_role", {"trusted_principals": ["arn:aws:iam::123:root"]})).outcome == "no_finding"
    assert _eval("IAM-002", _res("iam_role", {})).outcome == "not_evaluated"


def test_iam_003_key_age_boundary():
    assert _eval("IAM-003", _res("iam_user", {"access_key_age_days": 90})).outcome == "no_finding"
    assert _eval("IAM-003", _res("iam_user", {"access_key_age_days": 91})).outcome == "finding"
    assert _eval("IAM-003", _res("iam_user", {})).outcome == "not_evaluated"


def test_iam_004_mfa_and_iam_005_unused():
    assert _eval("IAM-004", _res("iam_user", {"is_privileged": True, "mfa_enabled": False})).outcome == "finding"
    assert _eval("IAM-004", _res("iam_user", {"is_privileged": True, "mfa_enabled": True})).outcome == "no_finding"
    assert _eval("IAM-004", _res("iam_user", {"is_privileged": False, "mfa_enabled": False})).outcome == "no_finding"
    assert _eval("IAM-004", _res("iam_user", {})).outcome == "not_evaluated"

    assert _eval("IAM-005", _res("iam_role", {"is_privileged": True, "attached": False})).outcome == "finding"
    assert _eval("IAM-005", _res("iam_role", {"is_privileged": True, "last_used_days_ago": 100})).outcome == "finding"
    assert _eval("IAM-005", _res("iam_role", {"is_privileged": True, "attached": True, "last_used_days_ago": 5})).outcome == "no_finding"
    assert _eval("IAM-005", _res("iam_role", {"is_privileged": True})).outcome == "not_evaluated"


def test_network_rules():
    ssh_bad = _res("network_rule", {"ingress_rules": [{"action": "allow", "protocol": "tcp", "from_port": 22, "to_port": 22, "source_cidrs": ["0.0.0.0/0"]}]})
    ssh_good = _res("network_rule", {"ingress_rules": [{"action": "allow", "protocol": "tcp", "from_port": 22, "to_port": 22, "source_cidrs": ["10.0.0.0/8"]}]})
    assert _eval("NET-001", ssh_bad).outcome == "finding"
    assert _eval("NET-001", ssh_good).outcome == "no_finding"
    assert _eval("NET-001", _res("network_rule", {})).outcome == "not_evaluated"

    db_bad = _res("network_rule", {"ingress_rules": [{"action": "allow", "protocol": "tcp", "from_port": 5432, "to_port": 5432, "source_cidrs": ["::/0"]}]})
    assert _eval("NET-002", db_bad).outcome == "finding"
    assert _eval("NET-002", ssh_good).outcome == "no_finding"

    all_bad = _res("network_rule", {"ingress_rules": [{"action": "allow", "protocol": "-1", "source_cidrs": ["0.0.0.0/0"]}]})
    assert _eval("NET-003", all_bad).outcome == "finding"
    assert _eval("NET-003", ssh_good).outcome == "no_finding"

    egress_bad = _res("network_rule", {"egress_rules": [{"action": "allow", "protocol": "all", "destination_cidrs": ["0.0.0.0/0"]}]})
    egress_good = _res("network_rule", {"egress_rules": [{"action": "allow", "protocol": "tcp", "from_port": 443, "to_port": 443, "destination_cidrs": ["10.0.0.0/8"]}]})
    assert _eval("NET-004", egress_bad).outcome == "finding"
    assert _eval("NET-004", egress_good).outcome == "no_finding"


def test_data_compute_logging_rules():
    assert _eval("DATA-001", _res("database_instance", {"publicly_accessible": True})).outcome == "finding"
    assert _eval("DATA-001", _res("database_instance", {"publicly_accessible": False})).outcome == "no_finding"
    assert _eval("DATA-001", _res("database_instance", {})).outcome == "not_evaluated"

    assert _eval("DATA-002", _res("database_instance", {"encryption_at_rest": False})).outcome == "finding"
    assert _eval("DATA-002", _res("database_instance", {"encryption_at_rest": True})).outcome == "no_finding"

    assert _eval("COMP-001", _res("compute_instance", {"public_ip_assigned": True})).outcome == "finding"
    assert _eval("COMP-001", _res("compute_instance", {"public_ip_assigned": False})).outcome == "no_finding"
    assert _eval("COMP-001", _res("compute_instance", {"public_ip_assigned": True}), AuditPolicyConfig(comp_allow_public_ip=True)).outcome == "not_evaluated"

    assert _eval("LOG-001", _res("logging_config", {"enabled": False})).outcome == "finding"
    assert _eval("LOG-001", _res("logging_config", {"enabled": True})).outcome == "no_finding"
    assert _eval("LOG-001", _res("logging_config", {})).outcome == "not_evaluated"
