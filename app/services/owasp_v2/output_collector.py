"""OWASP Pipeline V2 — Output Collector & Persistence.

Persists every tool execution record immediately upon completion so:
- Original scanner commands, versions, timestamps, durations, exit codes,
  stdout, stderr, timeout flags, and skip reasons are permanently stored.
- A later tool failure never erases prior successful tool outputs.
"""

from __future__ import annotations

import logging
from typing import Optional

from sqlalchemy.orm import Session

from app.models.db.owasp_v2 import OWASPv2ToolExecution
from app.services.owasp_v2.tool_executor import ToolExecutionRecord

logger = logging.getLogger("sentinel.owasp_v2.collector")

# Guard against runaway multi-hundred-MB rows while retaining 100k+ subdomain / scan streams (up to 50 MB)
_MAX_STREAM_CHARS = 50_000_000


class OutputCollector:
    """Collects and persists original per-tool outputs for a V2 scan."""

    def __init__(self, v2_scan_id: str) -> None:
        self.v2_scan_id = v2_scan_id
        self._records: dict[str, ToolExecutionRecord] = {}
        self._db_ids: dict[str, str] = {}

    def save_tool_execution(
        self,
        db: Session,
        record: ToolExecutionRecord,
        findings_extracted: int = 0,
    ) -> OWASPv2ToolExecution:
        """Persist or update one tool execution immediately after completion."""
        self._records[record.tool_name] = record

        stdout_val = (record.stdout or "")[:_MAX_STREAM_CHARS]
        stderr_val = (record.stderr or "")[:_MAX_STREAM_CHARS]

        existing_id = self._db_ids.get(record.tool_name)
        entity: Optional[OWASPv2ToolExecution] = None
        if existing_id:
            entity = db.get(OWASPv2ToolExecution, existing_id)

        if entity is None:
            entity = OWASPv2ToolExecution(
                v2_scan_id=self.v2_scan_id,
                tool_name=record.tool_name,
                category=record.category,
                phase_number=record.phase_number,
                phase_name=record.phase_name,
                status=record.status,
                command_args=record.command_args,
                command_display=record.command_display,
                tool_version=record.tool_version[:255],
                target_used=record.target_used[:512],
                start_time=record.start_time,
                end_time=record.end_time,
                duration_seconds=record.duration_seconds,
                exit_code=record.exit_code,
                stdout=stdout_val,
                stderr=stderr_val,
                timeout_seconds=int(record.timeout_seconds or 0),
                timeout_hit=record.timeout_hit,
                partial_results_preserved=record.partial_results_preserved,
                skip_reason=record.skip_reason[:500],
                error_message=record.error_message[:2000],
                findings_extracted=findings_extracted,
            )
            db.add(entity)
        else:
            entity.status = record.status
            entity.command_args = record.command_args
            entity.command_display = record.command_display
            entity.tool_version = record.tool_version[:255]
            entity.start_time = record.start_time
            entity.end_time = record.end_time
            entity.duration_seconds = record.duration_seconds
            entity.exit_code = record.exit_code
            entity.stdout = stdout_val
            entity.stderr = stderr_val
            entity.timeout_hit = record.timeout_hit
            entity.partial_results_preserved = record.partial_results_preserved
            entity.skip_reason = record.skip_reason[:500]
            entity.error_message = record.error_message[:2000]
            entity.findings_extracted = findings_extracted

        db.commit()
        db.refresh(entity)
        self._db_ids[record.tool_name] = entity.id
        return entity

    def get_db_execution_id(self, tool_name: str) -> Optional[str]:
        return self._db_ids.get(tool_name)

    def get_record(self, tool_name: str) -> Optional[ToolExecutionRecord]:
        return self._records.get(tool_name)

    def all_records(self) -> list[ToolExecutionRecord]:
        return list(self._records.values())

