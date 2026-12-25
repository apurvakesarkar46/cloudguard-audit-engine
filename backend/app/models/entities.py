"""SQLAlchemy persistence models for users, token revocations, audits, and findings."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.session import Base


def _utcnow() -> datetime:
    return datetime.now(UTC)


def _new_id() -> str:
    return str(uuid.uuid4())


class User(Base):
    """Registered user account."""

    __tablename__ = "users"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_id)
    email: Mapped[str] = mapped_column(String(255), unique=True, index=True, nullable=False)
    full_name: Mapped[str] = mapped_column(String(120), nullable=False)
    password_hash: Mapped[str] = mapped_column(String(512), nullable=False)
    role: Mapped[str] = mapped_column(String(32), default="analyst", nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    is_demo: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    audits: Mapped[list[AuditRun]] = relationship(
        "AuditRun", back_populates="owner", cascade="all, delete-orphan"
    )


class RevokedToken(Base):
    """Revoked JWT identifiers (`jti`) persisted on logout."""

    __tablename__ = "revoked_tokens"

    jti: Mapped[str] = mapped_column(String(64), primary_key=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    revoked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)


class AuditRun(Base):
    """Single completed cloud configuration security audit."""

    __tablename__ = "audit_runs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_id)
    owner_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    provider: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    account_id: Mapped[str] = mapped_column(String(128), default="unknown", nullable=False)
    source_type: Mapped[str] = mapped_column(String(32), nullable=False)  # upload|demo_fixture|live_readonly
    source_filename: Mapped[str | None] = mapped_column(String(255), nullable=True)
    status: Mapped[str] = mapped_column(String(32), default="completed", nullable=False)

    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    completed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    resources_received: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    resources_evaluated: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    rules_evaluated: Mapped[int] = mapped_column(Integer, default=0, nullable=False)

    findings_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    no_finding_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    not_evaluated_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    error_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)

    severity_counts: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    warnings: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    errors: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    # Only stored when RETAIN_RAW_SNAPSHOT=true
    raw_snapshot_json: Mapped[str | None] = mapped_column(Text, nullable=True)

    owner: Mapped[User] = relationship("User", back_populates="audits")
    findings: Mapped[list[FindingRecord]] = relationship(
        "FindingRecord", back_populates="audit", cascade="all, delete-orphan"
    )
    evaluations: Mapped[list[EvaluationRecord]] = relationship(
        "EvaluationRecord", back_populates="audit", cascade="all, delete-orphan"
    )


class FindingRecord(Base):
    """Individual security finding detected during an audit run."""

    __tablename__ = "findings"
    __table_args__ = (
        Index("ix_findings_audit_severity", "audit_id", "severity"),
        Index("ix_findings_fingerprint", "fingerprint"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_id)
    audit_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("audit_runs.id", ondelete="CASCADE"), nullable=False, index=True
    )
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    rule_id: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="open", nullable=False)
    provider: Mapped[str] = mapped_column(String(32), nullable=False)
    resource_id: Mapped[str] = mapped_column(String(255), nullable=False)
    resource_name: Mapped[str] = mapped_column(String(255), nullable=False)
    resource_type: Mapped[str] = mapped_column(String(64), nullable=False)
    region: Mapped[str] = mapped_column(String(64), default="global", nullable=False)
    category: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    rationale: Mapped[str] = mapped_column(Text, default="", nullable=False)
    evidence: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    impact: Mapped[str] = mapped_column(Text, nullable=False)
    remediation: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    confidence: Mapped[str] = mapped_column(String(16), default="high", nullable=False)

    audit: Mapped[AuditRun] = relationship("AuditRun", back_populates="findings")


class EvaluationRecord(Base):
    """Summary of non-finding rule evaluations (not_evaluated / error) for transparency."""

    __tablename__ = "rule_evaluations"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_id)
    audit_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("audit_runs.id", ondelete="CASCADE"), nullable=False, index=True
    )
    rule_id: Mapped[str] = mapped_column(String(32), nullable=False)
    resource_id: Mapped[str] = mapped_column(String(255), nullable=False)
    resource_name: Mapped[str] = mapped_column(String(255), nullable=False)
    outcome: Mapped[str] = mapped_column(String(24), nullable=False)  # not_evaluated | error
    reason: Mapped[str] = mapped_column(Text, nullable=False)

    audit: Mapped[AuditRun] = relationship("AuditRun", back_populates="evaluations")
