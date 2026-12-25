"""Base interface for read-only cloud provider adapters."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass

from app.schemas.resource import NormalizedResource


class ProviderUnavailableError(RuntimeError):
    """Raised when a live connector is not configured or its SDK is unavailable."""


@dataclass(frozen=True)
class ProviderCapability:
    """Truthful capability descriptor reported to the API and UI."""

    provider: str
    display_name: str
    mode: str  # "snapshot" | "live_readonly"
    configured: bool
    available: bool
    read_only: bool
    status_label: str
    required_permissions: tuple[str, ...]
    notes: str


class CloudProviderAdapter(ABC):
    """Abstract read-only provider adapter contract.

    Implementations MUST NEVER create, modify, delete, or expose cloud resources.
    """

    read_only: bool = True

    @abstractmethod
    def capability(self) -> ProviderCapability:
        """Return truthful configuration/availability status for this adapter."""

    @abstractmethod
    def collect_resources(self) -> list[NormalizedResource]:
        """Collect normalized resources using read-only operations only."""
