"""OWASP Pipeline V2 — Coverage Manager.

Calculates evidence-based coverage WITHOUT fabricating automatic 100% coverage.
Strictly separates:
1. Tool Execution Coverage (which tools ran, failed, timed out, or skipped)
2. OWASP Assessment Coverage (per-category status across editions 2003–2025):
   - NOT_TESTED
   - TESTED_NO_FINDINGS
   - FINDINGS_DETECTED
   - PARTIALLY_TESTED
   - MANUAL_REVIEW_REQUIRED
   - TOOL_FAILED
"""

from __future__ import annotations

import logging
from typing import Any, Optional

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.db.owasp_v2 import OWASPv2Scan, OWASPv2ToolExecution
from app.services.owasp_v2.tool_registry import TOOL_REGISTRY
from app.taxonomy.lineage import OWASP_2025_CATEGORIES
from app.taxonomy.official_editions import OFFICIAL_EDITIONS_DATA

logger = logging.getLogger("sentinel.owasp_v2.coverage")

# Categories that inherently require human architectural/manual review beyond scanner automation
_MANUAL_HEAVY_2025 = {"A06", "A09"}

# Cross-reference from 2025 short ID (A01..A10) to historical edition category prefixes
_EDITIONS_TO_2025: dict[str, dict[str, list[str]]] = {
    "2025": {f"A{i:02d}:2025": [f"A{i:02d}"] for i in range(1, 11)},
    "2021": {
        "A01:2021": ["A01"], "A02:2021": ["A04"], "A03:2021": ["A05"],
        "A04:2021": ["A06"], "A05:2021": ["A02"], "A06:2021": ["A03"],
        "A07:2021": ["A07"], "A08:2021": ["A08"], "A09:2021": ["A09"],
        "A10:2021": ["A01"],
    },
    "2017": {
        "A1:2017": ["A05"], "A2:2017": ["A07"], "A3:2017": ["A04"],
        "A4:2017": ["A02"], "A5:2017": ["A01"], "A6:2017": ["A02"],
        "A7:2017": ["A05"], "A8:2017": ["A08"], "A9:2017": ["A03"],
        "A10:2017": ["A09"],
    },
    "2013": {
        "A1:2013": ["A05"], "A2:2013": ["A07"], "A3:2013": ["A05"],
        "A4:2013": ["A01"], "A5:2013": ["A02"], "A6:2013": ["A04"],
        "A7:2013": ["A01"], "A8:2013": ["A01"], "A9:2013": ["A03"],
        "A10:2013": ["A01"],
    },
}


def compute_coverage_from_execution(
    tool_executions: list[dict[str, Any]],
    findings_by_2025_id: dict[str, list[dict[str, Any]]],
    edition: str = "2025",
) -> dict[str, Any]:
    """Compute separated Tool Execution Coverage and OWASP Assessment Coverage."""
    # 1. Tool Execution Coverage
    total_catalog = TOOL_REGISTRY.total_tools
    exec_by_tool = {te["tool_name"].lower(): te for te in tool_executions}
    completed = [te for te in tool_executions if te["status"] == "COMPLETED"]
    failed = [te for te in tool_executions if te["status"] == "FAILED"]
    timed_out = [te for te in tool_executions if te["status"] == "TIMEOUT"]
    skipped = [te for te in tool_executions if te["status"] == "SKIPPED"]
    cancelled = [te for te in tool_executions if te["status"] == "CANCELLED"]
    applicable_ran = len(completed) + len(failed) + len(timed_out)

    tool_execution_coverage = {
        "total_catalog_tools": total_catalog,
        "executed_tools_count": len(completed),
        "failed_tools_count": len(failed),
        "timeout_tools_count": len(timed_out),
        "skipped_tools_count": len(skipped),
        "cancelled_tools_count": len(cancelled),
        "applicable_attempted_count": applicable_ran,
        "execution_completion_rate": round((len(completed) / applicable_ran) * 100, 1) if applicable_ran else 0.0,
    }

    # 2. OWASP Assessment Coverage for requested edition
    ed_obj = next((e for e in OFFICIAL_EDITIONS_DATA if str(e["edition_identifier"]) == str(edition)), None)
    if ed_obj:
        categories = [(c["category_code"], c["category_title"]) for c in ed_obj["categories"]]
    else:
        categories = list(OWASP_2025_CATEGORIES.items())

    assessment_matrix: list[dict[str, Any]] = []
    status_counts = {
        "NOT_TESTED": 0,
        "TESTED_NO_FINDINGS": 0,
        "FINDINGS_DETECTED": 0,
        "PARTIALLY_TESTED": 0,
        "MANUAL_REVIEW_REQUIRED": 0,
        "TOOL_FAILED": 0,
    }

    for cat_code, cat_title in categories:
        # Resolve corresponding 2025 short OWASP IDs (e.g. ["A01"])
        short_2025_ids = _resolve_short_2025_ids(edition, cat_code)

        # Find all registry tools mapped to those OWASP IDs
        mapped_tools = [
            t for t in TOOL_REGISTRY.all_tools
            if any(oid in t.owasp_categories for oid in short_2025_ids)
        ]
        cat_findings: list[dict[str, Any]] = []
        for oid in short_2025_ids:
            cat_findings.extend(findings_by_2025_id.get(oid, []))

        ran_ok: list[str] = []
        ran_fail: list[str] = []
        ran_timeout: list[str] = []
        was_skipped: list[str] = []

        for t in mapped_tools:
            rec = exec_by_tool.get(t.name.lower())
            if not rec:
                continue
            st = rec["status"]
            if st == "COMPLETED":
                ran_ok.append(t.name)
            elif st == "FAILED":
                ran_fail.append(t.name)
            elif st == "TIMEOUT":
                ran_timeout.append(t.name)
            elif st == "SKIPPED":
                was_skipped.append(t.name)

        # Determine exact coverage status from evidence
        non_info_findings = [
            f for f in cat_findings
            if f.get("verification_status") in ("CONFIRMED", "POTENTIAL", "UNVERIFIED")
        ]

        if not tool_executions:
            cov_status = "NOT_TESTED"
        elif non_info_findings:
            cov_status = "FINDINGS_DETECTED"
        elif any(oid in _MANUAL_HEAVY_2025 for oid in short_2025_ids):
            # Insecure Design (A06) and Logging/Alerting (A09) cannot be proven absent by automated scans alone
            cov_status = "MANUAL_REVIEW_REQUIRED"
        elif ran_ok and not ran_fail and not ran_timeout:
            cov_status = "TESTED_NO_FINDINGS" if not was_skipped else "PARTIALLY_TESTED"
        elif ran_ok and (ran_fail or ran_timeout):
            cov_status = "PARTIALLY_TESTED"
        elif (ran_fail or ran_timeout) and not ran_ok:
            cov_status = "TOOL_FAILED"
        else:
            cov_status = "NOT_TESTED"

        status_counts[cov_status] = status_counts.get(cov_status, 0) + 1

        assessment_matrix.append({
            "category_code": cat_code,
            "category_title": cat_title,
            "edition": edition,
            "coverage_status": cov_status,
            "findings_count": len(non_info_findings),
            "tools_completed": ran_ok,
            "tools_failed": ran_fail,
            "tools_timed_out": ran_timeout,
            "tools_skipped": was_skipped,
            "manual_review_note": (
                "Automated tools provide limited coverage; architecture, threat-model, or log telemetry review required."
                if cov_status == "MANUAL_REVIEW_REQUIRED" or any(oid in _MANUAL_HEAVY_2025 for oid in short_2025_ids)
                else ""
            ),
        })

    return {
        "edition": edition,
        "tool_execution_coverage": tool_execution_coverage,
        "owasp_assessment_coverage": {
            "total_categories": len(assessment_matrix),
            "status_counts": status_counts,
            "categories": assessment_matrix,
        },
    }


def _resolve_short_2025_ids(edition: str, cat_code: str) -> list[str]:
    if edition in _EDITIONS_TO_2025 and cat_code in _EDITIONS_TO_2025[edition]:
        return _EDITIONS_TO_2025[edition][cat_code]
    prefix = cat_code.split(":")[0].upper()
    if re_match := __import__("re").match(r"^A(\d+)$", prefix):
        num = int(re_match.group(1))
        if 1 <= num <= 10:
            return [f"A{num:02d}"]
    return ["A02"]


def get_latest_v2_coverage(
    db: Session,
    edition: str = "2025",
    scan_id: Optional[str] = None,
) -> dict[str, Any]:
    """Load the requested or latest completed V2 scan and return separated coverage metrics."""
    if scan_id:
        v2_scan = db.get(OWASPv2Scan, scan_id)
    else:
        stmt = (
            select(OWASPv2Scan)
            .where(OWASPv2Scan.status.in_(("COMPLETED", "RUNNING", "CANCELLED", "FAILED")))
            .order_by(OWASPv2Scan.created_at.desc())
        )
        v2_scan = db.scalars(stmt).first()

    if not v2_scan:
        cov = compute_coverage_from_execution([], {}, edition=edition)
        cov["scan_id"] = None
        cov["scan_status"] = "NO_SCANS_YET"
        return cov

    execs = db.scalars(
        select(OWASPv2ToolExecution).where(OWASPv2ToolExecution.v2_scan_id == v2_scan.id)
    ).all()
    exec_dicts = [
        {
            "tool_name": e.tool_name,
            "status": e.status,
            "duration_seconds": e.duration_seconds,
            "findings_extracted": e.findings_extracted,
        }
        for e in execs
    ]

    # Collect findings from Finding table tied to this scan's scan_job_id
    findings_by_2025: dict[str, list[dict[str, Any]]] = {}
    if v2_scan.scan_job_id:
        from app.models.db.finding import Finding
        f_list = db.scalars(select(Finding).where(Finding.scan_id == v2_scan.scan_job_id)).all()
        for f in f_list:
            ev = f.evidence or {}
            p2025 = str(ev.get("primary_2025_code") or "A02:2025").split(":")[0].upper()
            findings_by_2025.setdefault(p2025, []).append({
                "id": f.id,
                "title": f.title,
                "severity": f.severity,
                "verification_status": f.validation_status,
            })

    cov = compute_coverage_from_execution(exec_dicts, findings_by_2025, edition=edition)
    cov["scan_id"] = v2_scan.id
    cov["scan_status"] = v2_scan.status
    cov["target"] = v2_scan.target_input
    return cov

