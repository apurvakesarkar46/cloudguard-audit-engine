"""Health, rules catalogue, provider status, and demo fixture metadata routes."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, get_rule_registry
from app.core.config import Settings, get_settings
from app.db.session import get_db
from app.engine.registry import RuleRegistry
from app.models.entities import User
from app.providers.aws_readonly import AwsReadOnlyAdapter
from app.providers.azure_readonly import AzureReadOnlyAdapter
from app.providers.gcp_readonly import GcpReadOnlyAdapter
from app.providers.snapshot import SnapshotProviderAdapter
from app.schemas.audit import (
    DashboardMetricsResponse,
    FixtureInfoResponse,
    ProviderStatusResponse,
    RuleInfoResponse,
)
from app.services.audit_service import compute_dashboard_metrics
from app.services.fixture_service import list_fixtures

router = APIRouter(prefix="/api", tags=["Metadata & Discovery"])


@router.get("/health")
def health(settings: Settings = Depends(get_settings)) -> dict[str, object]:
    """Liveness and version endpoint (unauthenticated)."""
    return {
        "status": "ok",
        "service": settings.app_name,
        "version": settings.app_version,
        "environment": settings.app_env,
        "snapshot_mode": "available",
    }


@router.get("/rules", response_model=list[RuleInfoResponse])
def list_rules(
    registry: RuleRegistry = Depends(get_rule_registry),
    _user: User = Depends(get_current_user),
) -> list[RuleInfoResponse]:
    """List all registered deterministic detection rules."""
    return [
        RuleInfoResponse(
            rule_id=r.rule_id,
            title=r.title,
            category=r.category,
            severity=r.severity.value,  # type: ignore[arg-type]
            severity_rationale=r.severity_rationale,
            description=r.description,
            applicable_resource_types=list(r.applicable_resource_types),
            required_fields=list(r.required_fields),
            enabled=r.enabled,
        )
        for r in registry.list_rules(enabled_only=False)
    ]


@router.get("/providers", response_model=list[ProviderStatusResponse])
def list_providers(
    settings: Settings = Depends(get_settings),
    _user: User = Depends(get_current_user),
) -> list[ProviderStatusResponse]:
    """Return truthful availability and read-only permission requirements for each provider."""
    adapters = [
        SnapshotProviderAdapter(),
        AwsReadOnlyAdapter(enabled=settings.aws_connector_enabled),
        AzureReadOnlyAdapter(enabled=settings.azure_connector_enabled),
        GcpReadOnlyAdapter(enabled=settings.gcp_connector_enabled),
    ]
    result: list[ProviderStatusResponse] = []
    for adapter in adapters:
        cap = adapter.capability()
        result.append(
            ProviderStatusResponse(
                provider=cap.provider,
                display_name=cap.display_name,
                mode=cap.mode,
                configured=cap.configured,
                available=cap.available,
                read_only=cap.read_only,
                status_label=cap.status_label,
                required_permissions=list(cap.required_permissions),
                notes=cap.notes,
            )
        )
    return result


@router.get("/fixtures", response_model=list[FixtureInfoResponse])
def get_demo_fixtures(
    settings: Settings = Depends(get_settings),
    _user: User = Depends(get_current_user),
) -> list[FixtureInfoResponse]:
    """List bundled safe synthetic demo snapshots."""
    return list_fixtures(settings.sample_data_dir)


@router.get("/dashboard/metrics", response_model=DashboardMetricsResponse)
def dashboard_metrics(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> DashboardMetricsResponse:
    """Return real overview metrics computed strictly from the user's persisted audits."""
    return compute_dashboard_metrics(db, current_user)
