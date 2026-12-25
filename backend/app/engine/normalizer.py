"""Provider-neutral resource normalizer with strict validation."""

from __future__ import annotations

from typing import Any

from pydantic import ValidationError

from app.schemas.resource import NormalizedResource

_PROVIDER_ALIASES = {
    "aws": "aws",
    "amazon": "aws",
    "amazon-web-services": "aws",
    "azure": "azure",
    "microsoft-azure": "azure",
    "gcp": "gcp",
    "google": "gcp",
    "google-cloud": "gcp",
    "generic": "generic",
}

_RESOURCE_TYPE_ALIASES = {
    # Normalized canonical types
    "storage_bucket": "storage_bucket",
    "iam_role": "iam_role",
    "iam_user": "iam_user",
    "iam_policy": "iam_policy",
    "network_rule": "network_rule",
    "database_instance": "database_instance",
    "compute_instance": "compute_instance",
    "encryption_config": "encryption_config",
    "logging_config": "logging_config",
    # AWS aliases
    "s3_bucket": "storage_bucket",
    "aws_s3_bucket": "storage_bucket",
    "security_group": "network_rule",
    "aws_security_group": "network_rule",
    "rds_instance": "database_instance",
    "aws_rds_instance": "database_instance",
    "ec2_instance": "compute_instance",
    "aws_ec2_instance": "compute_instance",
    "cloudtrail": "logging_config",
    "aws_cloudtrail": "logging_config",
    "kms_key": "encryption_config",
    # Azure aliases
    "blob_container": "storage_bucket",
    "storage_account": "storage_bucket",
    "nsg": "network_rule",
    "network_security_group": "network_rule",
    "azure_sql": "database_instance",
    "sql_database": "database_instance",
    "virtual_machine": "compute_instance",
    "service_principal": "iam_role",
    "rbac_role": "iam_role",
    "monitor_diagnostic": "logging_config",
    "key_vault": "encryption_config",
    # GCP aliases
    "gcs_bucket": "storage_bucket",
    "firewall_rule": "network_rule",
    "cloud_sql": "database_instance",
    "gce_instance": "compute_instance",
    "service_account": "iam_role",
    "audit_log": "logging_config",
}


class SnapshotValidationError(ValueError):
    """Raised when uploaded snapshot structure or fields fail validation."""


def normalize_provider(raw: Any, fallback: str = "generic") -> str:
    if not isinstance(raw, str) or not raw.strip():
        return fallback
    key = raw.strip().lower().replace("_", "-").replace(" ", "-")
    return _PROVIDER_ALIASES.get(key, "")


def normalize_resource_type(raw: Any) -> str:
    if not isinstance(raw, str) or not raw.strip():
        raise SnapshotValidationError("Each resource must specify a non-empty 'resource_type'.")
    key = raw.strip().lower().replace("-", "_").replace(" ", "_")
    mapped = _RESOURCE_TYPE_ALIASES.get(key)
    if not mapped:
        raise SnapshotValidationError(
            f"Unsupported resource_type '{raw}'. Allowed types include storage_bucket, "
            "iam_role, iam_user, iam_policy, network_rule, database_instance, "
            "compute_instance, encryption_config, logging_config."
        )
    return mapped


def normalize_snapshot(
    payload: Any,
    *,
    selected_provider: str | None = None,
    max_resources: int = 1000,
    default_source: str = "upload",
) -> tuple[str, str, list[NormalizedResource], list[str]]:
    """Validate and normalize a parsed JSON/YAML snapshot document.

    Accepts either:
    - An object with top-level `resources` list (and optional `provider`, `account_id`, `metadata`).
    - A top-level list of resource objects (when `selected_provider` is given).

    Returns (provider, account_id, normalized_resources, warnings).
    """
    warnings: list[str] = []
    snapshot_account = "unknown"
    snapshot_provider = ""

    if isinstance(payload, dict):
        resources_raw = payload.get("resources")
        if not isinstance(resources_raw, list):
            raise SnapshotValidationError(
                "Snapshot object must contain a top-level 'resources' list."
            )
        if "provider" in payload and payload["provider"] is not None:
            snapshot_provider = normalize_provider(payload["provider"], fallback="")
            if not snapshot_provider:
                raise SnapshotValidationError(
                    f"Unsupported provider '{payload['provider']}'. Choose aws, azure, gcp, or generic."
                )
        if isinstance(payload.get("account_id"), str) and payload["account_id"].strip():
            snapshot_account = payload["account_id"].strip()[:128]
    elif isinstance(payload, list):
        resources_raw = payload
    else:
        raise SnapshotValidationError(
            "Snapshot must be a JSON/YAML object containing 'resources' or a list of resources."
        )

    if len(resources_raw) == 0:
        raise SnapshotValidationError("Snapshot contains no resources to evaluate.")

    if len(resources_raw) > max_resources:
        raise SnapshotValidationError(
            f"Snapshot exceeds the maximum allowed resource count ({max_resources})."
        )

    effective_provider = ""
    if selected_provider and selected_provider.lower() != "auto":
        effective_provider = normalize_provider(selected_provider, fallback="")
        if not effective_provider:
            raise SnapshotValidationError(
                f"Unsupported selected provider '{selected_provider}'."
            )
    else:
        effective_provider = snapshot_provider or "generic"

    normalized: list[NormalizedResource] = []
    for idx, item in enumerate(resources_raw):
        if not isinstance(item, dict):
            raise SnapshotValidationError(f"Resource at index {idx} must be an object/mapping.")

        item_provider = normalize_provider(item.get("provider"), fallback=effective_provider)
        if not item_provider:
            raise SnapshotValidationError(
                f"Resource at index {idx} has unsupported provider '{item.get('provider')}'."
            )

        res_type = normalize_resource_type(item.get("resource_type") or item.get("type"))

        res_id = item.get("resource_id") or item.get("id")
        if not isinstance(res_id, str) or not res_id.strip():
            raise SnapshotValidationError(
                f"Resource at index {idx} is missing a required string 'resource_id'."
            )

        res_name = item.get("name") or res_id
        if not isinstance(res_name, str) or not res_name.strip():
            raise SnapshotValidationError(
                f"Resource at index {idx} has an invalid 'name' field."
            )

        config = item.get("configuration")
        if config is None:
            config = {}
            warnings.append(
                f"Resource '{res_id}' omits 'configuration'; dependent rules will be marked not_evaluated."
            )
        elif not isinstance(config, dict):
            raise SnapshotValidationError(
                f"Resource '{res_id}' field 'configuration' must be an object/mapping."
            )

        metadata = item.get("metadata") if isinstance(item.get("metadata"), dict) else {}
        metadata = {**metadata, "source": metadata.get("source", default_source)}

        account_id = str(item.get("account_id") or snapshot_account).strip()[:128] or "unknown"
        region = str(item.get("region") or "global").strip()[:64] or "global"

        try:
            normalized.append(
                NormalizedResource(
                    provider=item_provider,  # type: ignore[arg-type]
                    account_id=account_id,
                    resource_id=res_id.strip()[:255],
                    resource_type=res_type,  # type: ignore[arg-type]
                    name=res_name.strip()[:255],
                    region=region,
                    configuration=config,
                    metadata=metadata,
                )
            )
        except ValidationError as exc:
            raise SnapshotValidationError(
                f"Resource '{res_id}' failed schema validation: {exc.errors()[0]['msg']}"
            ) from exc

    if snapshot_provider and selected_provider and selected_provider.lower() != "auto":
        if effective_provider != snapshot_provider and effective_provider != "generic":
            warnings.append(
                f"Snapshot declared provider '{snapshot_provider}', while scan was run with "
                f"selected provider '{effective_provider}'."
            )

    return effective_provider, snapshot_account, normalized, warnings
