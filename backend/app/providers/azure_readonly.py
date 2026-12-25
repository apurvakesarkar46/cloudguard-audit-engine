"""Optional read-only Azure live connector interface."""

from __future__ import annotations

from app.providers.base import (
    CloudProviderAdapter,
    ProviderCapability,
    ProviderUnavailableError,
)
from app.schemas.resource import NormalizedResource

REQUIRED_AZURE_READ_ONLY_PERMISSIONS = (
    "Microsoft.Storage/storageAccounts/read",
    "Microsoft.Storage/storageAccounts/blobServices/containers/read",
    "Microsoft.Network/networkSecurityGroups/read",
    "Microsoft.Sql/servers/read",
    "Microsoft.Sql/servers/databases/read",
    "Microsoft.Compute/virtualMachines/read",
    "Microsoft.Authorization/roleAssignments/read",
    "Microsoft.Insights/diagnosticSettings/read",
)


class AzureReadOnlyAdapter(CloudProviderAdapter):
    """Read-only Azure adapter stub using DefaultAzureCredential."""

    read_only = True

    def __init__(self, *, enabled: bool = False) -> None:
        self._enabled = enabled
        try:
            import azure.identity  # noqa: F401

            self._sdk_installed = True
        except ImportError:
            self._sdk_installed = False

    def capability(self) -> ProviderCapability:
        configured = self._enabled and self._sdk_installed
        if not self._enabled:
            status = "Not configured (disabled)"
            notes = (
                "Disabled by default. Use Snapshot Mode offline, or configure Managed Identity / "
                "Reader RBAC role and set AZURE_CONNECTOR_ENABLED=true."
            )
        elif not self._sdk_installed:
            status = "Unavailable (azure-identity SDK not installed)"
            notes = "Install azure-identity and azure-mgmt-* packages to enable read-only Azure collection."
        else:
            status = "Ready (managed identity required at scan time)"
            notes = "Uses read-only Azure Reader role via DefaultAzureCredential."

        return ProviderCapability(
            provider="azure",
            display_name="Azure Read-Only Connector",
            mode="live_readonly",
            configured=configured,
            available=configured,
            read_only=True,
            status_label=status,
            required_permissions=REQUIRED_AZURE_READ_ONLY_PERMISSIONS,
            notes=notes,
        )

    def collect_resources(self) -> list[NormalizedResource]:
        if not self._enabled:
            raise ProviderUnavailableError(
                "Azure live connector is disabled. Set AZURE_CONNECTOR_ENABLED=true or use snapshot mode."
            )
        if not self._sdk_installed:
            raise ProviderUnavailableError(
                "Optional Azure SDK dependencies are not installed in this environment."
            )
        raise ProviderUnavailableError(
            "Azure live collection requires explicit tenant/subscription authentication and "
            "has not been verified in this offline environment."
        )
