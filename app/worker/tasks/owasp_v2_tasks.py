"""OWASP Pipeline V2 — Celery Worker Tasks.

Completely independent of the legacy pipeline. Wraps OWASPv2Orchestrator
in `run_owasp_v2_pipeline_task` and provides a clean helper for threaded
execution when Redis/Celery broker is unavailable locally.
"""

from __future__ import annotations

import logging

from app.core.celery_app import celery_app
from app.services.owasp_v2.orchestrator import OWASPv2Orchestrator

logger = logging.getLogger("sentinel.worker.owasp_v2")


def run_owasp_v2_sync(v2_scan_id: str) -> dict:
    """Execute an OWASP Pipeline V2 scan synchronously inside the caller thread."""
    orchestrator = OWASPv2Orchestrator(v2_scan_id=v2_scan_id)
    return orchestrator.run()


@celery_app.task(name="owasp_v2.run_pipeline", bind=True, max_retries=0)
def run_owasp_v2_pipeline_task(self, target: str, scan_id: str) -> dict:
    """Celery task executing the sequential 15-phase OWASP Pipeline V2."""
    logger.info("[Celery V2] Starting OWASP Pipeline V2 scan '%s' for '%s'", scan_id, target)
    return run_owasp_v2_sync(v2_scan_id=scan_id)

