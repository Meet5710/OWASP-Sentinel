"""OWASP Pipeline V2 — ORM Models.

Stores dedicated V2 pipeline scan records, per-tool execution records with
original scanner outputs, and V2 coverage snapshots while preserving all
existing ScanJob, Finding, TechnicalObservation, and AuditEvent tables.
"""

from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, TimestampMixin, generate_uuid

if TYPE_CHECKING:
    from app.models.db.asset import AuthorizedAsset
    from app.models.db.scan import ScanJob
    from app.models.db.scope import ScopeGrant


class OWASPv2Scan(Base, TimestampMixin):
    """Tracks an independent OWASP Pipeline V2 assessment run."""

    __tablename__ = "owasp_v2_scans"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=generate_uuid)
    scan_job_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("scan_jobs.id", ondelete="SET NULL"), nullable=True, index=True
    )
    target_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("authorized_assets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    scope_grant_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("scope_grants.id", ondelete="CASCADE"), nullable=False, index=True
    )

    target_input: Mapped[str] = mapped_column(String(512), nullable=False)
    normalized_target: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    allow_intrusive: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)

    status: Mapped[str] = mapped_column(
        String(32), default="PENDING", nullable=False, index=True
    )  # PENDING, RUNNING, COMPLETED, FAILED, CANCELLED, CANCELLING
    cancel_requested: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    current_phase_number: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    current_phase: Mapped[str] = mapped_column(String(100), default="QUEUED", nullable=False)
    current_tool: Mapped[str | None] = mapped_column(String(100), nullable=True)

    total_tools: Mapped[int] = mapped_column(Integer, default=90, nullable=False)
    applicable_tools: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    completed_tools: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    failed_tools: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    timeout_tools: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    skipped_tools: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    waiting_tools: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    findings_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)

    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    duration_seconds: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)

    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    execution_summary: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    coverage_snapshot: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)

    # Relationships
    asset: Mapped["AuthorizedAsset"] = relationship("AuthorizedAsset")
    scope_grant: Mapped["ScopeGrant"] = relationship("ScopeGrant")
    scan_job: Mapped["ScanJob | None"] = relationship("ScanJob")
    tool_executions: Mapped[list["OWASPv2ToolExecution"]] = relationship(
        "OWASPv2ToolExecution",
        back_populates="v2_scan",
        cascade="all, delete-orphan",
        order_by="OWASPv2ToolExecution.phase_number, OWASPv2ToolExecution.created_at",
    )


class OWASPv2ToolExecution(Base, TimestampMixin):
    """Stores complete original execution telemetry and raw outputs for one tool."""

    __tablename__ = "owasp_v2_tool_executions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=generate_uuid)
    v2_scan_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("owasp_v2_scans.id", ondelete="CASCADE"), nullable=False, index=True
    )

    tool_name: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    category: Mapped[str] = mapped_column(String(120), nullable=False)
    phase_number: Mapped[int] = mapped_column(Integer, nullable=False, index=True)
    phase_name: Mapped[str] = mapped_column(String(100), nullable=False)

    status: Mapped[str] = mapped_column(
        String(32), default="PENDING", nullable=False, index=True
    )  # PENDING, RUNNING, COMPLETED, FAILED, TIMEOUT, SKIPPED, CANCELLED

    command_args: Mapped[list] = mapped_column(JSON, default=list, nullable=False)
    command_display: Mapped[str] = mapped_column(Text, default="", nullable=False)
    tool_version: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    target_used: Mapped[str] = mapped_column(String(512), default="", nullable=False)

    start_time: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    end_time: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    duration_seconds: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    exit_code: Mapped[int | None] = mapped_column(Integer, nullable=True)

    stdout: Mapped[str] = mapped_column(Text, default="", nullable=False)
    stderr: Mapped[str] = mapped_column(Text, default="", nullable=False)

    timeout_seconds: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    timeout_hit: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    partial_results_preserved: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    skip_reason: Mapped[str] = mapped_column(String(500), default="", nullable=False)
    error_message: Mapped[str] = mapped_column(Text, default="", nullable=False)
    findings_extracted: Mapped[int] = mapped_column(Integer, default=0, nullable=False)

    # Relationships
    v2_scan: Mapped["OWASPv2Scan"] = relationship("OWASPv2Scan", back_populates="tool_executions")

