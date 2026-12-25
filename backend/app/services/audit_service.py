"""Audit orchestration, persistence, filtering, and comparison services."""

from __future__ import annotations

import json
import math
from typing import Any

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session, selectinload

from app.core.config import Settings
from app.engine.normalizer import normalize_snapshot
from app.engine.registry import RuleRegistry
from app.engine.rules.base import AuditPolicyConfig
from app.engine.runner import AuditRunner
from app.engine.severity import SEVERITY_ORDER, empty_severity_counts
from app.models.entities import AuditRun, EvaluationRecord, FindingRecord, User
from app.schemas.audit import (
    AuditComparisonResponse,
    AuditDetailResponse,
    AuditSummaryResponse,
    DashboardMetricsResponse,
    EvaluationNoteResponse,
    FindingResponse,
    PaginatedAuditsResponse,
    PaginatedFindingsResponse,
)

SECURITY_DISCLAIMER = (
    "CloudGuard Audit is an automated configuration review aid. It does not guarantee "
    "security, compliance certification, or detection of every cloud misconfiguration. "
    "Always validate findings with qualified engineers before making changes."
)


def finding_to_response(record: FindingRecord) -> FindingResponse:
    return FindingResponse(
        finding_id=record.id,
        fingerprint=record.fingerprint,
        rule_id=record.rule_id,
        title=record.title,
        severity=record.severity,  # type: ignore[arg-type]
        status=record.status,
        provider=record.provider,
        resource_id=record.resource_id,
        resource_name=record.resource_name,
        resource_type=record.resource_type,
        region=record.region,
        category=record.category,
        description=record.description,
        rationale=record.rationale,
        evidence=record.evidence or [],
        impact=record.impact,
        remediation=record.remediation or [],
        confidence=record.confidence,  # type: ignore[arg-type]
    )


def audit_to_summary(audit: AuditRun) -> AuditSummaryResponse:
    return AuditSummaryResponse(
        id=audit.id,
        name=audit.name,
        provider=audit.provider,
        account_id=audit.account_id,
        source_type=audit.source_type,
        source_filename=audit.source_filename,
        status=audit.status,
        started_at=audit.started_at,
        completed_at=audit.completed_at,
        resources_received=audit.resources_received,
        resources_evaluated=audit.resources_evaluated,
        rules_evaluated=audit.rules_evaluated,
        findings_count=audit.findings_count,
        no_finding_count=audit.no_finding_count,
        not_evaluated_count=audit.not_evaluated_count,
        error_count=audit.error_count,
        severity_counts=audit.severity_counts or empty_severity_counts(),
        warnings=audit.warnings or [],
        errors=audit.errors or [],
    )


def audit_to_detail(audit: AuditRun) -> AuditDetailResponse:
    sorted_findings = sorted(
        audit.findings,
        key=lambda f: (SEVERITY_ORDER.get(f.severity, 99), f.rule_id, f.resource_id),
    )
    return AuditDetailResponse(
        **audit_to_summary(audit).model_dump(),
        findings=[finding_to_response(f) for f in sorted_findings],
        evaluation_notes=[
            EvaluationNoteResponse(
                rule_id=e.rule_id,
                resource_id=e.resource_id,
                resource_name=e.resource_name,
                outcome=e.outcome,
                reason=e.reason,
            )
            for e in audit.evaluations
        ],
        disclaimer=SECURITY_DISCLAIMER,
    )


def execute_and_persist_audit(
    db: Session,
    *,
    owner: User,
    registry: RuleRegistry,
    settings: Settings,
    raw_payload: Any,
    selected_provider: str | None,
    audit_name: str,
    source_type: str,
    source_filename: str | None,
) -> AuditDetailResponse:
    """Normalize a snapshot, execute all enabled rules, and persist results atomically."""
    provider, account_id, resources, norm_warnings = normalize_snapshot(
        raw_payload,
        selected_provider=selected_provider,
        max_resources=settings.max_resources_per_snapshot,
        default_source=source_type,
    )

    policy = AuditPolicyConfig(
        iam_max_access_key_age_days=settings.iam_max_access_key_age_days,
        comp_allow_public_ip=settings.comp_allow_public_ip,
    )
    runner = AuditRunner(registry=registry, policy=policy)
    result = runner.run(resources, initial_warnings=norm_warnings)

    audit = AuditRun(
        owner_id=owner.id,
        name=audit_name.strip()[:200] or f"{provider.upper()} Snapshot Audit",
        provider=provider,
        account_id=account_id,
        source_type=source_type,
        source_filename=source_filename,
        status="completed_with_errors" if result.error_count else "completed",
        started_at=result.started_at,
        completed_at=result.completed_at,
        resources_received=result.resources_received,
        resources_evaluated=result.resources_evaluated,
        rules_evaluated=result.rules_evaluated,
        findings_count=len(result.findings),
        no_finding_count=result.no_finding_count,
        not_evaluated_count=result.not_evaluated_count,
        error_count=result.error_count,
        severity_counts=result.severity_counts,
        warnings=result.warnings,
        errors=result.errors,
        raw_snapshot_json=json.dumps(raw_payload) if settings.retain_raw_snapshot else None,
    )
    db.add(audit)
    db.flush()

    for f in result.findings:
        db.add(
            FindingRecord(
                audit_id=audit.id,
                fingerprint=f.fingerprint,
                rule_id=f.rule_id,
                title=f.title,
                severity=f.severity,
                status=f.status,
                provider=f.provider,
                resource_id=f.resource_id,
                resource_name=f.resource_name,
                resource_type=f.resource_type,
                region=f.region,
                category=f.category,
                description=f.description,
                rationale=f.rationale,
                evidence=f.evidence,
                impact=f.impact,
                remediation=f.remediation,
                confidence=f.confidence,
            )
        )

    for note in result.evaluation_notes:
        db.add(
            EvaluationRecord(
                audit_id=audit.id,
                rule_id=note.rule_id,
                resource_id=note.resource_id,
                resource_name=note.resource_name,
                outcome=note.outcome,
                reason=note.reason,
            )
        )

    db.commit()

    loaded = db.scalar(
        select(AuditRun)
        .options(selectinload(AuditRun.findings), selectinload(AuditRun.evaluations))
        .where(AuditRun.id == audit.id)
    )
    assert loaded is not None
    return audit_to_detail(loaded)


def list_user_audits(
    db: Session,
    *,
    owner: User,
    page: int = 1,
    page_size: int = 10,
    provider: str | None = None,
) -> PaginatedAuditsResponse:
    stmt = select(AuditRun).where(AuditRun.owner_id == owner.id)
    if provider and provider.lower() != "all":
        stmt = stmt.where(AuditRun.provider == provider.lower())

    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    rows = db.scalars(
        stmt.order_by(AuditRun.completed_at.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    ).all()

    return PaginatedAuditsResponse(
        items=[audit_to_summary(r) for r in rows],
        total=total,
        page=page,
        page_size=page_size,
        total_pages=max(1, math.ceil(total / page_size)) if total else 1,
    )


def get_owned_audit_with_details(db: Session, owner: User, audit_id: str) -> AuditRun | None:
    return db.scalar(
        select(AuditRun)
        .options(selectinload(AuditRun.findings), selectinload(AuditRun.evaluations))
        .where(AuditRun.id == audit_id, AuditRun.owner_id == owner.id)
    )


def filter_audit_findings(
    db: Session,
    *,
    owner: User,
    audit_id: str,
    severity: str | None = None,
    category: str | None = None,
    provider: str | None = None,
    status: str | None = None,
    search: str | None = None,
    page: int = 1,
    page_size: int = 50,
) -> PaginatedFindingsResponse | None:
    audit = db.scalar(
        select(AuditRun.id).where(AuditRun.id == audit_id, AuditRun.owner_id == owner.id)
    )
    if audit is None:
        return None

    stmt = select(FindingRecord).where(FindingRecord.audit_id == audit_id)
    if severity and severity.upper() != "ALL":
        stmt = stmt.where(FindingRecord.severity == severity.upper())
    if category and category.lower() != "all":
        stmt = stmt.where(func.lower(FindingRecord.category) == category.lower())
    if provider and provider.lower() != "all":
        stmt = stmt.where(func.lower(FindingRecord.provider) == provider.lower())
    if status and status.lower() != "all":
        stmt = stmt.where(func.lower(FindingRecord.status) == status.lower())
    if search and search.strip():
        pattern = f"%{search.strip()}%"
        stmt = stmt.where(
            or_(
                FindingRecord.rule_id.ilike(pattern),
                FindingRecord.title.ilike(pattern),
                FindingRecord.resource_id.ilike(pattern),
                FindingRecord.resource_name.ilike(pattern),
                FindingRecord.description.ilike(pattern),
            )
        )

    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    rows = db.scalars(stmt).all()
    rows_sorted = sorted(
        rows, key=lambda f: (SEVERITY_ORDER.get(f.severity, 99), f.rule_id, f.resource_id)
    )
    start = (page - 1) * page_size
    page_items = rows_sorted[start : start + page_size]

    return PaginatedFindingsResponse(
        items=[finding_to_response(r) for r in page_items],
        total=total,
        page=page,
        page_size=page_size,
        total_pages=max(1, math.ceil(total / page_size)) if total else 1,
    )


def compare_audits(
    db: Session, *, owner: User, baseline_id: str, current_id: str
) -> AuditComparisonResponse | None:
    baseline = get_owned_audit_with_details(db, owner, baseline_id)
    current = get_owned_audit_with_details(db, owner, current_id)
    if baseline is None or current is None:
        return None

    base_map = {f.fingerprint: finding_to_response(f) for f in baseline.findings}
    curr_map = {f.fingerprint: finding_to_response(f) for f in current.findings}

    new_keys = sorted(set(curr_map) - set(base_map))
    resolved_keys = sorted(set(base_map) - set(curr_map))
    unchanged_keys = sorted(set(curr_map) & set(base_map))

    def _sort(items: list[FindingResponse]) -> list[FindingResponse]:
        return sorted(
            items, key=lambda f: (SEVERITY_ORDER.get(f.severity, 99), f.rule_id, f.resource_id)
        )

    new_findings = _sort([curr_map[k] for k in new_keys])
    resolved_findings = _sort([base_map[k] for k in resolved_keys])
    unchanged_findings = _sort([curr_map[k] for k in unchanged_keys])

    return AuditComparisonResponse(
        baseline=audit_to_summary(baseline),
        current=audit_to_summary(current),
        summary={
            "new": len(new_findings),
            "resolved": len(resolved_findings),
            "unchanged": len(unchanged_findings),
        },
        new_findings=new_findings,
        resolved_findings=resolved_findings,
        unchanged_findings=unchanged_findings,
    )


def compute_dashboard_metrics(db: Session, owner: User) -> DashboardMetricsResponse:
    """Compute overview metrics strictly from persisted database audits."""
    audits = db.scalars(
        select(AuditRun)
        .where(AuditRun.owner_id == owner.id)
        .order_by(AuditRun.completed_at.desc())
    ).all()

    severity_dist = empty_severity_counts()
    provider_counts: dict[str, int] = {}
    total_resources = 0
    total_findings = 0

    for a in audits:
        total_resources += a.resources_evaluated
        total_findings += a.findings_count
        provider_counts[a.provider] = provider_counts.get(a.provider, 0) + 1
        for sev, count in (a.severity_counts or {}).items():
            if sev in severity_dist:
                severity_dist[sev] += int(count)

    return DashboardMetricsResponse(
        total_audits=len(audits),
        total_resources_scanned=total_resources,
        total_open_findings=total_findings,
        critical_high_findings=severity_dist["CRITICAL"] + severity_dist["HIGH"],
        severity_distribution=severity_dist,
        provider_breakdown=provider_counts,
        recent_audits=[audit_to_summary(a) for a in audits[:6]],
        has_data=len(audits) > 0,
    )
