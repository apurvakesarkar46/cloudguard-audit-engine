"""Normalized cloud resource schemas shared across adapters and rules."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

ProviderName = Literal["aws", "azure", "gcp", "generic"]

ResourceType = Literal[
    "storage_bucket",
    "iam_role",
    "iam_user",
    "iam_policy",
    "network_rule",
    "database_instance",
    "compute_instance",
    "encryption_config",
    "logging_config",
]


class NormalizedResource(BaseModel):
    """Provider-neutral representation of a cloud resource."""

    provider: ProviderName
    account_id: str = Field(default="unknown", max_length=128)
    resource_id: str = Field(min_length=1, max_length=255)
    resource_type: ResourceType
    name: str = Field(min_length=1, max_length=255)
    region: str = Field(default="global", max_length=64)
    configuration: dict[str, Any] = Field(default_factory=dict)
    metadata: dict[str, Any] = Field(default_factory=dict)
