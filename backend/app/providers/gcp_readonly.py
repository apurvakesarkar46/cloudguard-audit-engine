"""Optional read-only Google Cloud live connector interface."""

from __future__ import annotations

from app.providers.base import (
    CloudProviderAdapter,
    ProviderCapability,
    ProviderUnavailableError,
)
from app.schemas.resource import NormalizedResource

REQUIRED_GCP_READ_ONLY_PERMISSIONS = (
    "storage.buckets.list",
    "storage.buckets.getIamPolicy",
    "compute.firewalls.list",
    "compute.instances.list",
    "cloudsql.instances.list",
    "resourcemanager.projects.getIamPolicy",
    "iam.roles.list",
    "logging.sinks.list",
)


class GcpReadOnlyAdapter(CloudProviderAdapter):
    """Read-only GCP adapter stub using Application Default Credentials."""

    read_only = True

    def __init__(self, *, enabled: bool = False) -> None:
        self._enabled = enabled
        try:
            import google.auth  # noqa: F401

            self._sdk_installed = True
        except ImportError:
            self._sdk_installed = False

    def capability(self) -> ProviderCapability:
        configured = self._enabled and self._sdk_installed
        if not self._enabled:
            status = "Not configured (disabled)"
            notes = (
                "Disabled by default. Use Snapshot Mode offline, or configure a read-only "
                "Security Reviewer IAM binding with ADC and set GCP_CONNECTOR_ENABLED=true."
            )
        elif not self._sdk_installed:
            status = "Unavailable (google-auth SDK not installed)"
            notes = "Install google-cloud-* SDK packages to enable read-only GCP collection."
        else:
            status = "Ready (ADC required at scan time)"
            notes = "Uses read-only Application Default Credentials. Never mutates resources."

        return ProviderCapability(
            provider="gcp",
            display_name="Google Cloud Read-Only Connector",
            mode="live_readonly",
            configured=configured,
            available=configured,
            read_only=True,
            status_label=status,
            required_permissions=REQUIRED_GCP_READ_ONLY_PERMISSIONS,
            notes=notes,
        )

    def collect_resources(self) -> list[NormalizedResource]:
        if not self._enabled:
            raise ProviderUnavailableError(
                "GCP live connector is disabled. Set GCP_CONNECTOR_ENABLED=true or use snapshot mode."
            )
        if not self._sdk_installed:
            raise ProviderUnavailableError(
                "Optional GCP SDK dependencies are not installed in this environment."
            )
        raise ProviderUnavailableError(
            "GCP live collection requires explicit project/ADC authentication and "
            "has not been verified in this offline environment."
        )
