"""Audit lifecycle routes: upload, run fixture, list, detail, findings filter, export, compare, delete."""

from __future__ import annotations

import re

from fastapi import (
    APIRouter,
    Depends,
    File,
    Form,
    HTTPException,
    Query,
    Response,
    UploadFile,
    status,
)
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, get_rule_registry
from app.core.config import Settings, get_settings
from app.db.session import get_db
from app.engine.normalizer import SnapshotValidationError
from app.engine.registry import RuleRegistry
from app.models.entities import User
from app.providers.snapshot import parse_snapshot_bytes
from app.schemas.audit import (
    AuditComparisonResponse,
    AuditDetailResponse,
    PaginatedAuditsResponse,
    PaginatedFindingsResponse,
    RunFixtureRequest,
)
from app.services.audit_service import (
    audit_to_detail,
    compare_audits,
    execute_and_persist_audit,
    filter_audit_findings,
    get_owned_audit_with_details,
    list_user_audits,
)
from app.services.fixture_service import load_fixture_bytes
from app.services.report_service import export_csv, export_html, export_json

router = APIRouter(prefix="/api/audits", tags=["Audits & Reports"])


def _safe_filename(raw: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", raw).strip("_")
    return cleaned[:100] or "cloudguard_report"


@router.post("", response_model=AuditDetailResponse, status_code=status.HTTP_201_CREATED)
async def create_audit_from_upload(
    file: UploadFile = File(..., description="JSON or YAML cloud configuration snapshot"),
    provider: str = Form(default="auto", description="Target provider: auto, aws, azure, gcp, or generic"),
    audit_name: str = Form(default="", description="Optional label for this audit run"),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    registry: RuleRegistry = Depends(get_rule_registry),
    settings: Settings = Depends(get_settings),
) -> AuditDetailResponse:
    """Upload a JSON/YAML snapshot file, validate it safely, run all rules, and store results."""
    filename = file.filename or "snapshot.json"
    # Read slightly over the limit to reject oversized uploads safely without buffering huge payloads.
    raw_bytes = await file.read(settings.max_upload_size_bytes + 1)
    if len(raw_bytes) > settings.max_upload_size_bytes:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"Uploaded file exceeds the {settings.max_upload_size_mb} MB size limit.",
        )

    try:
        parsed = parse_snapshot_bytes(
            raw_bytes,
            filename,
            max_size_bytes=settings.max_upload_size_bytes,
        )
        return execute_and_persist_audit(
            db,
            owner=current_user,
            registry=registry,
            settings=settings,
            raw_payload=parsed,
            selected_provider=provider,
            audit_name=audit_name or f"Audit — {filename}",
            source_type="upload",
            source_filename=_safe_filename(filename),
        )
    except SnapshotValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc


@router.post("/demo", response_model=AuditDetailResponse, status_code=status.HTTP_201_CREATED)
def run_demo_fixture_audit(
    payload: RunFixtureRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    registry: RuleRegistry = Depends(get_rule_registry),
    settings: Settings = Depends(get_settings),
) -> AuditDetailResponse:
    """Run an audit against one of the bundled synthetic demo snapshots."""
    try:
        spec, raw_bytes = load_fixture_bytes(settings.sample_data_dir, payload.fixture_id)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc

    try:
        parsed = parse_snapshot_bytes(
            raw_bytes,
            spec.filename,
            max_size_bytes=settings.max_upload_size_bytes,
        )
        return execute_and_persist_audit(
            db,
            owner=current_user,
            registry=registry,
            settings=settings,
            raw_payload=parsed,
            selected_provider=spec.provider,
            audit_name=payload.audit_name or f"{spec.title}",
            source_type="demo_fixture",
            source_filename=spec.filename,
        )
    except SnapshotValidationError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.get("", response_model=PaginatedAuditsResponse)
def list_audits(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=10, ge=1, le=100),
    provider: str | None = Query(default=None),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> PaginatedAuditsResponse:
    """List paginated audit history for the authenticated user."""
    return list_user_audits(db, owner=current_user, page=page, page_size=page_size, provider=provider)


# NOTE: `/compare` MUST be declared before `/{audit_id}` so FastAPI matches it cleanly.
@router.get("/compare", response_model=AuditComparisonResponse)
def compare_two_audits(
    baseline_id: str = Query(..., min_length=1),
    current_id: str = Query(..., min_length=1),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> AuditComparisonResponse:
    """Compare two audits owned by the current user using stable finding fingerprints."""
    comparison = compare_audits(db, owner=current_user, baseline_id=baseline_id, current_id=current_id)
    if comparison is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="One or both audit IDs were not found.",
        )
    return comparison


@router.get("/{audit_id}", response_model=AuditDetailResponse)
def get_audit(
    audit_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> AuditDetailResponse:
    """Retrieve full summary, findings, and evaluation notes for an audit."""
    audit = get_owned_audit_with_details(db, current_user, audit_id)
    if audit is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Audit not found.")
    return audit_to_detail(audit)


@router.delete("/{audit_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_audit(
    audit_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    """Delete an audit record owned by the current user."""
    audit = get_owned_audit_with_details(db, current_user, audit_id)
    if audit is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Audit not found.")
    db.delete(audit)
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/{audit_id}/findings", response_model=PaginatedFindingsResponse)
def get_audit_findings(
    audit_id: str,
    severity: str | None = Query(default=None),
    category: str | None = Query(default=None),
    provider: str | None = Query(default=None),
    finding_status: str | None = Query(default=None, alias="status"),
    search: str | None = Query(default=None, max_length=120),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> PaginatedFindingsResponse:
    """Filter and paginate findings belonging to a specific audit."""
    result = filter_audit_findings(
        db,
        owner=current_user,
        audit_id=audit_id,
        severity=severity,
        category=category,
        provider=provider,
        status=finding_status,
        search=search,
        page=page,
        page_size=page_size,
    )
    if result is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Audit not found.")
    return result


@router.get("/{audit_id}/export")
def export_audit_report(
    audit_id: str,
    format: str = Query(default="json", pattern="^(json|csv|html)$"),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    """Download a machine-readable or executive audit report (json, csv, or html)."""
    audit = get_owned_audit_with_details(db, current_user, audit_id)
    if audit is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Audit not found.")
    detail = audit_to_detail(audit)
    base_name = _safe_filename(f"cloudguard_{detail.provider}_{detail.id[:8]}")

    if format == "json":
        content = export_json(detail)
        media_type = "application/json"
        ext = "json"
    elif format == "csv":
        content = export_csv(detail)
        media_type = "text/csv; charset=utf-8"
        ext = "csv"
    else:
        content = export_html(detail)
        media_type = "text/html; charset=utf-8"
        ext = "html"

    return Response(
        content=content,
        media_type=media_type,
        headers={
            "Content-Disposition": f'attachment; filename="{base_name}.{ext}"',
            "X-Content-Type-Options": "nosniff",
        },
    )
