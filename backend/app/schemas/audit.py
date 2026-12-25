"""Pydantic schemas for audits, findings, comparisons, rules, and providers."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

SeverityLevel = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
ConfidenceLevel = Literal["high", "medium", "low"]
EvaluationOutcome = Literal["finding", "no_finding", "not_evaluated", "error"]


class EvidenceItem(BaseModel):
    """Single deterministic piece of evidence supporting a finding."""

    field: str
    observed: Any
    expected: Any = None


class FindingResponse(BaseModel):
    """Serialized finding returned by the API."""

    model_config = ConfigDict(from_attributes=True)

    finding_id: str
    fingerprint: str
    rule_id: str
    title: str
    severity: SeverityLevel
    status: str
    provider: str
    resource_id: str
    resource_name: str
    resource_type: str
    region: str
    category: str
    description: str
    rationale: str
    evidence: list[dict[str, Any]]
    impact: str
    remediation: list[str]
    confidence: ConfidenceLevel


class EvaluationNoteResponse(BaseModel):
    """Transparent record of rules skipped (not_evaluated) or errored."""

    model_config = ConfigDict(from_attributes=True)

    rule_id: str
    resource_id: str
    resource_name: str
    outcome: str
    reason: str


class AuditSummaryResponse(BaseModel):
    """Lightweight summary of a single audit run."""

    id: str
    name: str
    provider: str
    account_id: str
    source_type: str
    source_filename: str | None = None
    status: str
    started_at: datetime
    completed_at: datetime
    resources_received: int
    resources_evaluated: int
    rules_evaluated: int
    findings_count: int
    no_finding_count: int
    not_evaluated_count: int
    error_count: int
    severity_counts: dict[str, int]
    warnings: list[str] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)


class AuditDetailResponse(AuditSummaryResponse):
    """Full audit detail including findings and non-evaluated records."""

    findings: list[FindingResponse] = Field(default_factory=list)
    evaluation_notes: list[EvaluationNoteResponse] = Field(default_factory=list)
    disclaimer: str


class PaginatedAuditsResponse(BaseModel):
    items: list[AuditSummaryResponse]
    total: int
    page: int
    page_size: int
    total_pages: int


class PaginatedFindingsResponse(BaseModel):
    items: list[FindingResponse]
    total: int
    page: int
    page_size: int
    total_pages: int


class RuleInfoResponse(BaseModel):
    """Metadata for a single registered detection rule."""

    rule_id: str
    title: str
    category: str
    severity: SeverityLevel
    severity_rationale: str
    description: str
    applicable_resource_types: list[str]
    required_fields: list[str]
    enabled: bool = True


class AuditComparisonResponse(BaseModel):
    """Diff between baseline and current audits using stable fingerprints."""

    baseline: AuditSummaryResponse
    current: AuditSummaryResponse
    summary: dict[str, int]
    new_findings: list[FindingResponse]
    resolved_findings: list[FindingResponse]
    unchanged_findings: list[FindingResponse]


class ProviderStatusResponse(BaseModel):
    """Truthful capability and configuration status for each provider."""

    provider: str
    display_name: str
    mode: str
    configured: bool
    available: bool
    read_only: bool = True
    status_label: str
    required_permissions: list[str]
    notes: str


class FixtureInfoResponse(BaseModel):
    """Metadata about a bundled safe demo snapshot fixture."""

    fixture_id: str
    filename: str
    provider: str
    title: str
    description: str
    resource_count: int


class RunFixtureRequest(BaseModel):
    """Run an audit against one of the bundled demo fixtures."""

    fixture_id: str = Field(min_length=1, max_length=64)
    audit_name: str | None = Field(default=None, max_length=200)


class DashboardMetricsResponse(BaseModel):
    """Aggregated overview metrics derived strictly from persisted user audits."""

    total_audits: int
    total_resources_scanned: int
    total_open_findings: int
    critical_high_findings: int
    severity_distribution: dict[str, int]
    provider_breakdown: dict[str, int]
    recent_audits: list[AuditSummaryResponse]
    has_data: bool
