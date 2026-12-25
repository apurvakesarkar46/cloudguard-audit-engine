"""Optional read-only AWS live connector interface.

This module uses the standard AWS credential chain (never root keys or hardcoded
secrets). It remains disabled and reports itself as unavailable unless explicitly
enabled and configured with `boto3` and least-privilege read-only IAM permissions.
"""

from __future__ import annotations

from app.providers.base import (
    CloudProviderAdapter,
    ProviderCapability,
    ProviderUnavailableError,
)
from app.schemas.resource import NormalizedResource

REQUIRED_AWS_READ_ONLY_PERMISSIONS = (
    "s3:ListAllMyBuckets",
    "s3:GetBucketPublicAccessBlock",
    "s3:GetBucketAcl",
    "s3:GetBucketPolicy",
    "s3:GetEncryptionConfiguration",
    "s3:GetBucketLogging",
    "iam:ListRoles",
    "iam:ListUsers",
    "iam:ListAttachedRolePolicies",
    "iam:ListMFADevices",
    "iam:GetAccountSummary",
    "ec2:DescribeSecurityGroups",
    "ec2:DescribeInstances",
    "rds:DescribeDBInstances",
    "cloudtrail:DescribeTrails",
    "cloudtrail:GetTrailStatus",
)


class AwsReadOnlyAdapter(CloudProviderAdapter):
    """Read-only AWS adapter stub using standard credential chain."""

    read_only = True

    def __init__(self, *, enabled: bool = False) -> None:
        self._enabled = enabled
        try:
            import boto3  # noqa: F401

            self._sdk_installed = True
        except ImportError:
            self._sdk_installed = False

    def capability(self) -> ProviderCapability:
        configured = self._enabled and self._sdk_installed
        if not self._enabled:
            status = "Not configured (disabled)"
            notes = (
                "Disabled by default. Use Snapshot Mode offline, or install boto3, "
                "attach a read-only IAM role, and set AWS_CONNECTOR_ENABLED=true."
            )
        elif not self._sdk_installed:
            status = "Unavailable (boto3 not installed)"
            notes = "Install optional dependency 'boto3' to enable read-only AWS API collection."
        else:
            status = "Ready (credential chain required at scan time)"
            notes = "Uses standard AWS SDK credential chain (IAM role / SSO / env). Never mutates resources."

        return ProviderCapability(
            provider="aws",
            display_name="AWS Read-Only Connector",
            mode="live_readonly",
            configured=configured,
            available=configured,
            read_only=True,
            status_label=status,
            required_permissions=REQUIRED_AWS_READ_ONLY_PERMISSIONS,
            notes=notes,
        )

    def collect_resources(self) -> list[NormalizedResource]:
        if not self._enabled:
            raise ProviderUnavailableError(
                "AWS live connector is disabled. Set AWS_CONNECTOR_ENABLED=true after configuring "
                "a read-only IAM role or use snapshot upload mode."
            )
        if not self._sdk_installed:
            raise ProviderUnavailableError(
                "Optional dependency 'boto3' is not installed in this environment."
            )
        raise ProviderUnavailableError(
            "AWS live collection requires explicit AWS credentials/role configuration and "
            "has not been verified in this offline environment."
        )
