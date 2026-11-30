"""OWASP Pipeline V2 — FastAPI Router.

Exposes the independent V2 assessment endpoints:
  - POST /api/v1/owasp-v2/scan
  - GET  /api/v1/owasp-v2/scan/{scan_id}
  - POST /api/v1/owasp-v2/scan/{scan_id}/cancel
  - GET  /api/v1/owasp-v2/scan/{scan_id}/tools
  - GET  /api/v1/owasp-v2/scan/{scan_id}/tool/{tool_name}
  - GET  /api/v1/owasp-v2/coverage
  - GET  /api/v1/owasp-v2/tools
  - GET  /api/v1/owasp-v2/scans
"""

from __future__ import annotations

import logging
import threading
from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.core.exceptions import SentinelException
from app.db.session import get_db
from app.models.db.asset import AuthorizedAsset
from app.models.db.owasp_v2 import OWASPv2Scan, OWASPv2ToolExecution
from app.models.db.scan import ScanJob
from app.services.asset_service import check_target_authorization
from app.services.audit_service import record_audit_event
from app.services.owasp_v2.applicability import parse_target
from app.services.owasp_v2.coverage_manager import get_latest_v2_coverage
from app.services.owasp_v2.dependency_manager import PHASE_SPECS, PipelinePhase
from app.services.owasp_v2.scan_state import (
    USER_SKIP_SENTINEL,
    request_v2_scan_cancellation,
    request_v2_tool_skip,
)
from app.services.owasp_v2.tool_registry import TOOL_REGISTRY
from app.services.path_finder_service import validate_target_ssrf_safety
from app.services.path_finder_state import state_store
from app.worker.tasks.owasp_v2_tasks import run_owasp_v2_pipeline_task, run_owasp_v2_sync

logger = logging.getLogger("sentinel.api.owasp_v2")
router = APIRouter()


class OWASPv2ScanStartRequest(BaseModel):
    target: str = Field(..., description="Authorized target URL, domain, or IP")
    allow_intrusive: bool = Field(
        default=True,
        description="Explicitly authorize controlled injection/auth testing inside approved scope",
    )


@router.post("/scan", status_code=status.HTTP_202_ACCEPTED)
def start_owasp_v2_scan(
    request: OWASPv2ScanStartRequest,
    db: Session = Depends(get_db),
):
    """Validate authorization, scope, and SSRF safety, create V2 scan record, and launch V2 pipeline."""
    target = request.target.strip()
    if not target:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Target URL, hostname, or IP is required.",
        )

    # 1. Target Authorization & Scope Verification first (determines whether private IP lab is permitted)
    clearance = check_target_authorization(db=db, target=target)
    if not clearance.is_authorized or not clearance.asset_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "error": "Unauthorized Target",
                "code": clearance.status,
                "message": clearance.reason,
            },
        )

    asset = db.get(AuthorizedAsset, clearance.asset_id)
    if not asset or not asset.scope_grant:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Authorized asset or linked scope grant not found.",
        )
    scope = asset.scope_grant

    # 2. SSRF Protection Guard (honors scope.allow_private_ips for authorized lab environments)
    try:
        validate_target_ssrf_safety(
            target,
            allow_private=bool(scope.allow_private_ips or asset.is_private_ip),
        )
    except SentinelException as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={"error": "SSRF Protection Blocked", "code": exc.code, "message": exc.message},
        ) from exc

    # 3. Create ScanJob + independent OWASPv2Scan record
    parsed_info = parse_target(target, allow_intrusive=request.allow_intrusive)
    scan_job = ScanJob(
        target_id=asset.id,
        scope_grant_id=scope.id,
        status="PENDING",
        total_checks=TOOL_REGISTRY.total_tools,
        scan_metadata={
            "pipeline": "owasp-v2",
            "target_input": target,
            "scope_code": scope.scope_code,
        },
    )
    db.add(scan_job)
    db.flush()

    v2_scan = OWASPv2Scan(
        scan_job_id=scan_job.id,
        target_id=asset.id,
        scope_grant_id=scope.id,
        target_input=target,
        normalized_target=parsed_info.to_dict(),
        allow_intrusive=request.allow_intrusive,
        status="PENDING",
        current_phase_number=0,
        current_phase="QUEUED",
        total_tools=TOOL_REGISTRY.total_tools,
        waiting_tools=TOOL_REGISTRY.total_tools,
    )
    db.add(v2_scan)
    db.commit()
    db.refresh(v2_scan)

    scan_job.scan_metadata = {**scan_job.scan_metadata, "v2_scan_id": v2_scan.id}
    db.commit()

    record_audit_event(
        db=db,
        event_type="OWASP_V2_SCAN_STARTED",
        actor=scope.authorized_by,
        target_id=asset.id,
        scope_id=scope.id,
        description=f"OWASP Pipeline V2 queued for '{target}' (V2 Scan ID: {v2_scan.id}).",
        metadata={"v2_scan_id": v2_scan.id, "scan_job_id": scan_job.id, "target": target},
    )

    # 4. Dispatch exclusively to V2 Celery task (or daemon thread when Celery/Redis broker offline)
    if state_store.is_redis_available():
        try:
            run_owasp_v2_pipeline_task.delay(target, v2_scan.id)
        except Exception as exc:
            logger.warning("Celery V2 dispatch failed (%s); starting daemon worker thread.", exc)
            threading.Thread(
                target=run_owasp_v2_sync,
                args=(v2_scan.id,),
                name=f"owasp-v2-{v2_scan.id[:8]}",
                daemon=True,
            ).start()
    else:
        threading.Thread(
            target=run_owasp_v2_sync,
            args=(v2_scan.id,),
            name=f"owasp-v2-{v2_scan.id[:8]}",
            daemon=True,
        ).start()

    return {
        "message": "OWASP Pipeline V2 started",
        "scan_id": v2_scan.id,
        "scan_job_id": scan_job.id,
        "status": v2_scan.status,
    }


@router.get("/scan/{scan_id}")
def get_owasp_v2_scan_status(
    scan_id: str,
    db: Session = Depends(get_db),
):
    """Return real-time V2 scan progress without simulation."""
    v2_scan = db.get(OWASPv2Scan, scan_id)
    if not v2_scan:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"OWASP V2 scan '{scan_id}' not found.",
        )

    live = state_store.get_metrics(f"v2:{scan_id}") or {}
    is_terminal = v2_scan.status in ("COMPLETED", "FAILED", "CANCELLED")

    phase_name = str(v2_scan.current_phase if is_terminal else (live.get("current_phase") or v2_scan.current_phase))
    phase_num = int(v2_scan.current_phase_number if is_terminal else (live.get("current_phase_number") or v2_scan.current_phase_number))
    try:
        phase_title = PHASE_SPECS[PipelinePhase(phase_num)].title if phase_num in PipelinePhase._value2member_map_ else phase_name
    except Exception:
        phase_title = phase_name

    total_tools = int(v2_scan.total_tools or TOOL_REGISTRY.total_tools)
    completed_tools = int(v2_scan.completed_tools if is_terminal else live.get("completed_tools", v2_scan.completed_tools))
    failed_tools = int(v2_scan.failed_tools if is_terminal else live.get("failed_tools", v2_scan.failed_tools))
    timeout_tools = int(v2_scan.timeout_tools if is_terminal else live.get("timeout_tools", v2_scan.timeout_tools))
    skipped_tools = int(v2_scan.skipped_tools if is_terminal else live.get("skipped_tools", v2_scan.skipped_tools))
    waiting_tools = max(0, total_tools - (completed_tools + failed_tools + timeout_tools + skipped_tools))

    return {
        "scan_id": v2_scan.id,
        "scan_job_id": v2_scan.scan_job_id,
        "target_id": v2_scan.target_id,
        "target": v2_scan.target_input,
        "status": v2_scan.status if is_terminal else str(live.get("status") or v2_scan.status),
        "cancel_requested": v2_scan.cancel_requested,
        "current_phase_number": phase_num,
        "current_phase": phase_name,
        "current_phase_title": phase_title,
        "total_phases": len(PipelinePhase),
        "current_tool": None if is_terminal else (live.get("current_tool") or v2_scan.current_tool),
        "total_tools": total_tools,
        "completed_tools": completed_tools,
        "waiting_tools": waiting_tools,
        "failed_tools": failed_tools,
        "timeout_tools": timeout_tools,
        "skipped_tools": skipped_tools,
        "findings_count": int(v2_scan.findings_count if is_terminal else live.get("findings_count", v2_scan.findings_count)),
        "duration_seconds": float(v2_scan.duration_seconds if is_terminal else live.get("duration_seconds", v2_scan.duration_seconds)),
        "started_at": v2_scan.started_at.isoformat() if v2_scan.started_at else None,
        "completed_at": v2_scan.completed_at.isoformat() if v2_scan.completed_at else None,
        "error_message": v2_scan.error_message,
        "execution_summary": v2_scan.execution_summary,
    }


@router.post("/scan/{scan_id}/cancel")
def cancel_owasp_v2_scan(
    scan_id: str,
    db: Session = Depends(get_db),
):
    """Request immediate cancellation of a running or queued V2 scan."""
    rec = request_v2_scan_cancellation(db, scan_id)
    if not rec:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"OWASP V2 scan '{scan_id}' not found.",
        )
    return {
        "scan_id": rec.id,
        "status": rec.status,
        "cancel_requested": rec.cancel_requested,
        "message": "Cancellation requested; active tool inside sentinel_kali will be terminated.",
    }


@router.delete("/scan/{scan_id}")
def delete_owasp_scan_history(
    scan_id: str,
    db: Session = Depends(get_db),
):
    """Delete a persisted scan history entry and its per-tool execution records."""
    v2_scan = db.get(OWASPv2Scan, scan_id)
    if not v2_scan:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Scan '{scan_id}' not found.",
        )

    if v2_scan.status in ("PENDING", "RUNNING", "CANCELLING"):
        state_store.set_control_flag(f"v2:{scan_id}", "CANCELLED")

    target_input = v2_scan.target_input
    db.execute(delete(OWASPv2ToolExecution).where(OWASPv2ToolExecution.v2_scan_id == scan_id))
    db.delete(v2_scan)
    db.commit()

    return {
        "deleted": True,
        "scan_id": scan_id,
        "target": target_input,
        "message": f"Deleted scan history entry '{scan_id}'.",
    }


@router.post("/scan/{scan_id}/tool/{tool_name}/skip")
def skip_owasp_v2_tool(
    scan_id: str,
    tool_name: str,
    db: Session = Depends(get_db),
):
    """Immediately terminate/skip one tool inside sentinel_kali and advance to the next tool."""
    res = request_v2_tool_skip(db=db, scan_id=scan_id, tool_name=tool_name)
    if not res:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"OWASP V2 scan '{scan_id}' not found.",
        )
    return res


@router.get("/scan/{scan_id}/tools")
def get_owasp_v2_scan_tools(
    scan_id: str,
    db: Session = Depends(get_db),
):
    """Return per-tool execution details (status, phase, version, duration, skip reason, command)."""
    v2_scan = db.get(OWASPv2Scan, scan_id)
    if not v2_scan:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")

    rows = db.scalars(
        select(OWASPv2ToolExecution)
        .where(OWASPv2ToolExecution.v2_scan_id == scan_id)
        .order_by(OWASPv2ToolExecution.phase_number, OWASPv2ToolExecution.created_at)
    ).all()

    now = datetime.now(timezone.utc)

    def _effective_duration(r: OWASPv2ToolExecution) -> float:
        if r.status == "RUNNING" and r.start_time:
            st = r.start_time if r.start_time.tzinfo else r.start_time.replace(tzinfo=timezone.utc)
            return round(max(0.0, (now - st).total_seconds()), 1)
        return float(r.duration_seconds or 0.0)

    def _display_skip_reason(r: OWASPv2ToolExecution) -> str:
        if r.skip_reason == USER_SKIP_SENTINEL:
            return "Skip requested by user — terminating tool…"
        return r.skip_reason or ""

    return {
        "scan_id": scan_id,
        "count": len(rows),
        "tools": [
            {
                "id": r.id,
                "tool_name": r.tool_name,
                "category": r.category,
                "phase_number": r.phase_number,
                "phase_name": r.phase_name,
                "status": r.status,
                "command_display": r.command_display,
                "tool_version": r.tool_version,
                "target_used": r.target_used,
                "duration_seconds": _effective_duration(r),
                "exit_code": r.exit_code,
                "timeout_seconds": r.timeout_seconds,
                "timeout_hit": r.timeout_hit,
                "partial_results_preserved": r.partial_results_preserved,
                "skip_reason": _display_skip_reason(r),
                "error_message": r.error_message,
                "findings_extracted": r.findings_extracted,
                "stdout_length": len(r.stdout or ""),
                "stderr_length": len(r.stderr or ""),
            }
            for r in rows
        ],
    }


@router.get("/scan/{scan_id}/tool/{tool_name}")
def get_owasp_v2_tool_output(
    scan_id: str,
    tool_name: str,
    db: Session = Depends(get_db),
):
    """Return complete original command, metadata, stdout, and stderr for one tool execution."""
    row = db.scalars(
        select(OWASPv2ToolExecution)
        .where(OWASPv2ToolExecution.v2_scan_id == scan_id)
        .where(OWASPv2ToolExecution.tool_name == tool_name)
    ).first()
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Tool execution record not found.")
    return {
        "id": row.id,
        "scan_id": row.v2_scan_id,
        "tool_name": row.tool_name,
        "phase_number": row.phase_number,
        "phase_name": row.phase_name,
        "status": row.status,
        "command_args": row.command_args,
        "command_display": row.command_display,
        "tool_version": row.tool_version,
        "target_used": row.target_used,
        "start_time": row.start_time.isoformat() if row.start_time else None,
        "end_time": row.end_time.isoformat() if row.end_time else None,
        "duration_seconds": row.duration_seconds,
        "exit_code": row.exit_code,
        "stdout": row.stdout,
        "stderr": row.stderr,
        "timeout_seconds": row.timeout_seconds,
        "timeout_hit": row.timeout_hit,
        "partial_results_preserved": row.partial_results_preserved,
        "skip_reason": row.skip_reason,
        "error_message": row.error_message,
        "findings_extracted": row.findings_extracted,
    }


@router.get("/coverage")
def get_owasp_v2_coverage(
    edition: str = "2025",
    scan_id: Optional[str] = None,
    db: Session = Depends(get_db),
):
    """Return separated Tool Execution Coverage and OWASP Assessment Coverage from real V2 evidence."""
    return get_latest_v2_coverage(db=db, edition=edition, scan_id=scan_id)


@router.get("/tools")
def get_owasp_v2_tool_registry():
    """Return all registered V2 tool definitions and phase metadata."""
    return TOOL_REGISTRY.get_summary()


@router.get("/scans")
def list_owasp_v2_scans(
    limit: int = 50,
    db: Session = Depends(get_db),
):
    """List recent OWASP Pipeline V2 scans with full telemetry for history and reload reattachment."""
    rows = db.scalars(select(OWASPv2Scan).order_by(OWASPv2Scan.created_at.desc()).limit(limit)).all()
    return [
        {
            "scan_id": r.id,
            "scan_job_id": r.scan_job_id,
            "target_id": r.target_id,
            "target": r.target_input,
            "status": r.status,
            "cancel_requested": r.cancel_requested,
            "current_phase_number": r.current_phase_number,
            "current_phase": r.current_phase,
            "current_tool": r.current_tool,
            "total_tools": r.total_tools,
            "completed_tools": r.completed_tools,
            "waiting_tools": r.waiting_tools,
            "failed_tools": r.failed_tools,
            "timeout_tools": r.timeout_tools,
            "skipped_tools": r.skipped_tools,
            "findings_count": r.findings_count,
            "duration_seconds": r.duration_seconds,
            "started_at": r.started_at.isoformat() if r.started_at else None,
            "created_at": r.created_at.isoformat() if r.created_at else None,
            "completed_at": r.completed_at.isoformat() if r.completed_at else None,
            "error_message": r.error_message,
            "execution_summary": r.execution_summary,
        }
        for r in rows
    ]

