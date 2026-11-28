"""OWASP Sentinel - Full 76-Tool OWASP Pipeline Celery Worker Tasks (Layer 3)."""

from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timezone

from app.core.celery_app import celery_app
from app.db.session import SessionLocal
from app.models.db.asset import AuthorizedAsset
from app.models.db.finding import TechnicalObservation
from app.models.db.scan import ScanJob
from app.scanner.registry import rule_registry
from app.services.analyzer import analyze_owasp_outputs
from app.services.audit_service import record_audit_event
from app.services.finding_service import process_observations_into_findings
from app.services.pipeline import TOOL_COMMANDS, run_full_owasp_pipeline
from app.taxonomy.lineage import OWASP_2025_CATEGORIES

logger = logging.getLogger("sentinel.worker.pipeline")

_SEVERITY_BY_OWASP_ID: dict[str, str] = {
    "A01": "HIGH",
    "A02": "MEDIUM",
    "A03": "HIGH",
    "A04": "HIGH",
    "A05": "CRITICAL",
    "A06": "MEDIUM",
    "A07": "HIGH",
    "A08": "HIGH",
    "A09": "MEDIUM",
    "A10": "LOW",
}


async def execute_full_pipeline_and_persist(target: str, scan_id: str) -> dict:
    """Execute the 76-tool pipeline, analyze findings, update DB/Coverage Matrix/Audit log."""
    with SessionLocal() as db:
        scan = db.get(ScanJob, scan_id)
        if not scan:
            logger.error("ScanJob '%s' not found for Full 76-Tool OWASP Pipeline.", scan_id)
            return {"error": f"ScanJob '{scan_id}' not found"}

        scan.status = "RUNNING"
        scan.started_at = datetime.now(timezone.utc)
        scan.total_checks = len(TOOL_COMMANDS)
        scan.scan_metadata = {
            **(scan.scan_metadata or {}),
            "tools_completed": 0,
            "total_tools": len(TOOL_COMMANDS),
            "current_tool": "initializing",
        }
        db.commit()

        def _update_progress(done_count: int, total_count: int, last_tool: str) -> None:
            # Persist live progress cleanly every tool completion
            with SessionLocal() as prog_db:
                row = prog_db.get(ScanJob, scan_id)
                if row:
                    row.total_checks = total_count
                    row.scan_metadata = {
                        **(row.scan_metadata or {}),
                        "tools_completed": done_count,
                        "total_tools": total_count,
                        "current_tool": last_tool,
                    }
                    prog_db.commit()

        try:
            raw_results = await run_full_owasp_pipeline(target, on_progress=_update_progress)
            findings_raw = analyze_owasp_outputs(raw_results, target)

            asset = db.get(AuthorizedAsset, scan.target_id)
            observations: list[TechnicalObservation] = []

            for f in findings_raw:
                owasp_id = f["owasp_id"]
                owasp_code_2025 = f"{owasp_id}:2025"
                owasp_title = OWASP_2025_CATEGORIES.get(owasp_code_2025, "OWASP Top 10 Risk")
                issue_slug = f"PIPELINE_{owasp_id}_{f['title'].upper().replace(' ', '_').replace('/', '_')}"
                rule_id = f"PIPELINE-76-{owasp_id}"

                obs = TechnicalObservation(
                    scan_id=scan.id,
                    target_id=scan.target_id,
                    rule_id=rule_id,
                    technical_issue_type=issue_slug[:100],
                    title=f["title"][:255],
                    severity=_SEVERITY_BY_OWASP_ID.get(owasp_id, "MEDIUM"),
                    confidence="FIRM",
                    evidence={
                        "target": target,
                        "summary": f["evidence"],
                        "owasp_matched_code": owasp_code_2025,
                        "owasp_matched_title": owasp_title,
                        "base_mappings": {"2025": f"{owasp_code_2025}-{owasp_title}"},
                        "pipeline": "Automated (76-Tool Pipeline)",
                    },
                    remediation=f"Remediate {f['title']} ({owasp_code_2025} {owasp_title}) verified via 76-tool Kali pipeline.",
                    references=["https://owasp.org/Top10/"],
                )
                db.add(obs)
                observations.append(obs)

            db.commit()
            for obs in observations:
                db.refresh(obs)

            persisted = process_observations_into_findings(
                db=db,
                scan_id=scan.id,
                target_id=scan.target_id,
                observations=observations,
            )

            upgraded_categories: list[str] = []
            for f in findings_raw:
                owasp_id = f["owasp_id"]
                owasp_code_2025 = f"{owasp_id}:2025"
                was_upgraded = rule_registry.mark_pipeline_coverage(owasp_code_2025, f["title"])
                if was_upgraded:
                    upgraded_categories.append(owasp_code_2025)
                record_audit_event(
                    db=db,
                    event_type="PIPELINE_FINDING_RECORDED",
                    actor="Automated (76-Tool Pipeline)",
                    target_id=scan.target_id,
                    scope_id=scan.scope_grant_id,
                    description=f"[{owasp_code_2025}] {f['title']} detected for {target}: {f['evidence']}",
                    metadata={
                        "scan_id": scan.id,
                        "owasp_id": owasp_id,
                        "coverage_updated": was_upgraded,
                        "coverage_status": "Automated (76-Tool Pipeline)",
                    },
                )

            scan.status = "COMPLETED"
            scan.completed_at = datetime.now(timezone.utc)
            scan.total_checks = len(TOOL_COMMANDS)
            scan.failed_checks = len(persisted)
            scan.passed_checks = max(0, len(TOOL_COMMANDS) - len(persisted))
            scan.scan_metadata = {
                **(scan.scan_metadata or {}),
                "tools_executed": len(raw_results),
                "tools_completed": len(raw_results),
                "total_tools": len(TOOL_COMMANDS),
                "current_tool": "completed",
                "findings_count": len(persisted),
                "upgraded_coverage_categories": upgraded_categories,
                "coverage_label": "Automated (76-Tool Pipeline)",
            }
            if asset:
                asset.last_assessed_at = scan.completed_at
            db.commit()

            logger.info(
                "Full 76-tool pipeline scan '%s' completed for '%s': %d findings persisted.",
                scan.id,
                target,
                len(persisted),
            )
            return {
                "scan_id": scan.id,
                "status": "COMPLETED",
                "findings_count": len(persisted),
                "upgraded_categories": upgraded_categories,
            }
        except Exception as exc:
            logger.exception("Full 76-tool pipeline scan '%s' failed: %s", scan_id, exc)
            scan.status = "FAILED"
            scan.completed_at = datetime.now(timezone.utc)
            scan.error_message = str(exc)[:1000]
            db.commit()
            return {"scan_id": scan.id, "status": "FAILED", "error": str(exc)}


@celery_app.task(name="app.worker.tasks.run_full_pipeline_task", bind=True, max_retries=1)
def run_full_pipeline_task(self, target: str, scan_id: str) -> dict:
    """Celery task wrapping the async Full 76-Tool OWASP Pipeline execution."""
    try:
        return asyncio.run(execute_full_pipeline_and_persist(target=target, scan_id=scan_id))
    except Exception as exc:
        logger.error("[Celery] run_full_pipeline_task failed for %s: %s", target, exc)
        raise self.retry(exc=exc, countdown=15)

