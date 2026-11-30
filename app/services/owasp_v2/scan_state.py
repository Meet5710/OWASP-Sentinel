"""OWASP Pipeline V2 — Scan State Manager.

Tracks real-time V2 pipeline execution state (current phase, current tool,
completed/waiting/failed/timed-out/skipped tools, duration, findings count,
and cancellation status). Publishes snapshots to both Redis/memory `state_store`
and the `owasp_v2_scans` database table so multi-process Celery + FastAPI
deployments stay strictly synchronized without frontend progress simulation.
"""

from __future__ import annotations

import logging
import threading
from datetime import datetime, timezone
from typing import Any, Optional

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.db.owasp_v2 import OWASPv2Scan, OWASPv2ToolExecution
from app.services.owasp_v2.dependency_manager import PHASE_SPECS, PipelinePhase
from app.services.owasp_v2.tool_registry import TOOL_REGISTRY
from app.services.path_finder_state import state_store

USER_SKIP_SENTINEL = "__USER_SKIP_REQUESTED__"

logger = logging.getLogger("sentinel.owasp_v2.state")


class ScanStateManager:
    """Thread-safe, DB + Redis backed live progress tracker for one V2 scan."""

    def __init__(self, scan_id: str, total_tools: int | None = None) -> None:
        self.scan_id = scan_id
        self._lock = threading.Lock()
        self._cancelled = False
        self._status = "RUNNING"
        self._current_phase: PipelinePhase = PipelinePhase.TARGET_VALIDATION
        self._current_tool: Optional[str] = None
        self._total_tools = int(total_tools if total_tools is not None else TOOL_REGISTRY.total_tools)
        self._applicable_tools = 0
        self._completed_tools = 0
        self._failed_tools = 0
        self._timeout_tools = 0
        self._skipped_tools = 0
        self._findings_count = 0
        self._start_time = datetime.now(timezone.utc)
        self._phases_completed: set[int] = set()

    @property
    def waiting_tools(self) -> int:
        processed = self._completed_tools + self._failed_tools + self._timeout_tools + self._skipped_tools
        return max(0, self._total_tools - processed)

    def set_phase(self, phase: PipelinePhase, db: Optional[Session] = None) -> None:
        with self._lock:
            self._current_phase = phase
            self._current_tool = None
        self._sync(db)

    def mark_phase_completed(self, phase: PipelinePhase) -> None:
        with self._lock:
            self._phases_completed.add(int(phase))

    def mark_tool_running(self, tool_name: str, db: Optional[Session] = None) -> None:
        with self._lock:
            self._current_tool = tool_name
        self._sync(db)

    def record_tool_outcome(
        self,
        status: str,
        findings_delta: int = 0,
        db: Optional[Session] = None,
    ) -> None:
        st = status.upper()
        with self._lock:
            if st == "COMPLETED":
                self._completed_tools += 1
                self._applicable_tools += 1
            elif st == "FAILED":
                self._failed_tools += 1
                self._applicable_tools += 1
            elif st == "TIMEOUT":
                self._timeout_tools += 1
                self._applicable_tools += 1
            elif st == "SKIPPED":
                self._skipped_tools += 1
            elif st == "CANCELLED":
                self._applicable_tools += 1
            self._findings_count += max(0, findings_delta)
        self._sync(db)

    def set_findings_count(self, count: int, db: Optional[Session] = None) -> None:
        """Set exact persisted findings count after incremental deduplication."""
        with self._lock:
            self._findings_count = max(0, int(count))
        self._sync(db)

    def is_tool_skipped(self, tool_name: str, db: Optional[Session] = None) -> bool:
        """Check whether the user requested skipping a specific tool in this V2 scan."""
        if state_store.get_control_flag(f"v2:{self.scan_id}:skip:{tool_name}") == "SKIP":
            return True
        if db is not None:
            try:
                row = db.scalars(
                    select(OWASPv2ToolExecution)
                    .where(
                        OWASPv2ToolExecution.v2_scan_id == self.scan_id,
                        OWASPv2ToolExecution.tool_name == tool_name,
                    )
                ).first()
                if row and row.skip_reason == USER_SKIP_SENTINEL:
                    return True
            except Exception:
                pass
        return False

    def set_final_status(
        self,
        status: str,
        findings_count: Optional[int] = None,
        db: Optional[Session] = None,
    ) -> None:
        with self._lock:
            self._status = status
            self._current_tool = None
            if findings_count is not None:
                self._findings_count = findings_count
        self._sync(db)

    def is_cancelled(self, db: Optional[Session] = None) -> bool:
        with self._lock:
            if self._cancelled:
                return True
        if state_store.get_control_flag(f"v2:{self.scan_id}") == "CANCELLED":
            with self._lock:
                self._cancelled = True
            return True
        if db is not None:
            try:
                rec = db.get(OWASPv2Scan, self.scan_id)
                if rec and (rec.cancel_requested or rec.status == "CANCELLED"):
                    with self._lock:
                        self._cancelled = True
                    return True
            except Exception:
                pass
        return False

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            elapsed = (datetime.now(timezone.utc) - self._start_time).total_seconds()
            spec = PHASE_SPECS.get(self._current_phase)
            return {
                "scan_id": self.scan_id,
                "status": "CANCELLED" if (self._cancelled and self._status == "RUNNING") else self._status,
                "current_phase_number": int(self._current_phase),
                "current_phase": self._current_phase.name,
                "current_phase_title": spec.title if spec else self._current_phase.name,
                "current_tool": self._current_tool,
                "total_tools": self._total_tools,
                "applicable_tools": self._applicable_tools,
                "completed_tools": self._completed_tools,
                "failed_tools": self._failed_tools,
                "timeout_tools": self._timeout_tools,
                "skipped_tools": self._skipped_tools,
                "waiting_tools": self.waiting_tools,
                "findings_count": self._findings_count,
                "duration_seconds": round(elapsed, 1),
                "phases_completed": len(self._phases_completed),
                "total_phases": len(PipelinePhase),
            }

    def _sync(self, db: Optional[Session]) -> None:
        snap = self.snapshot()
        try:
            state_store.set_metrics(f"v2:{self.scan_id}", snap)
        except Exception as exc:
            logger.debug("State store sync failed: %s", exc)

        if db is not None:
            try:
                rec = db.get(OWASPv2Scan, self.scan_id)
                if rec:
                    rec.current_phase_number = snap["current_phase_number"]
                    rec.current_phase = snap["current_phase"]
                    rec.current_tool = snap["current_tool"]
                    rec.applicable_tools = snap["applicable_tools"]
                    rec.completed_tools = snap["completed_tools"]
                    rec.failed_tools = snap["failed_tools"]
                    rec.timeout_tools = snap["timeout_tools"]
                    rec.skipped_tools = snap["skipped_tools"]
                    rec.waiting_tools = snap["waiting_tools"]
                    rec.findings_count = snap["findings_count"]
                    rec.duration_seconds = snap["duration_seconds"]
                    db.commit()
            except Exception as exc:
                logger.debug("DB progress sync failed: %s", exc)


def request_v2_scan_cancellation(db: Session, scan_id: str) -> Optional[OWASPv2Scan]:
    """Signal cancellation across Redis/memory state_store and DB."""
    state_store.set_control_flag(f"v2:{scan_id}", "CANCELLED")
    rec = db.get(OWASPv2Scan, scan_id)
    if not rec:
        return None
    rec.cancel_requested = True
    if rec.status in ("PENDING", "RUNNING"):
        rec.status = "CANCELLING"
    db.commit()
    db.refresh(rec)
    return rec


def request_v2_tool_skip(db: Session, scan_id: str, tool_name: str) -> Optional[dict[str, Any]]:
    """Signal immediate skip/termination of a single tool without aborting the V2 scan."""
    rec = db.get(OWASPv2Scan, scan_id)
    if not rec:
        return None
    state_store.set_control_flag(f"v2:{scan_id}:skip:{tool_name}", "SKIP")

    tool_row = db.scalars(
        select(OWASPv2ToolExecution)
        .where(
            OWASPv2ToolExecution.v2_scan_id == scan_id,
            OWASPv2ToolExecution.tool_name == tool_name,
        )
    ).first()
    if tool_row and tool_row.status == "RUNNING":
        tool_row.skip_reason = USER_SKIP_SENTINEL
        db.commit()

    return {
        "scan_id": scan_id,
        "tool_name": tool_name,
        "skip_requested": True,
        "message": f"Skip requested for '{tool_name}'; terminating this tool cleanly and continuing pipeline.",
    }
