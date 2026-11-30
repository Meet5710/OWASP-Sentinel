"""OWASP Sentinel - Finding Management & OWASP Mapping Endpoints."""

from collections import defaultdict

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.core.exceptions import SentinelException
from app.db.session import get_db
from app.models.db.asset import AuthorizedAsset
from app.models.db.finding import FindingCategoryMapping
from app.models.db.owasp_v2 import OWASPv2Scan, OWASPv2ToolExecution
from app.models.db.scan import ScanJob
from app.models.schemas.common import ErrorResponse
from app.models.schemas.finding import (
    FindingCategoryMappingResponse,
    FindingResponse,
    FindingStatusUpdateRequest,
    OWASPCategoryCount,
    OWASPFindingsSummaryResponse,
)
from app.services import finding_service
from app.services.owasp_v2.finding_persistence import (
    _build_tool_evidence_record_from_db,
    extract_affected_urls,
)

router = APIRouter()


@router.get(
    "",
    response_model=list[FindingResponse],
    summary="List Findings with Multi-Dimensional Filters",
)
def list_findings(
    target_id: str | None = None,
    scan_id: str | None = None,
    severity: str | None = None,
    owasp_edition: str | None = None,
    owasp_category: str | None = None,
    confidence: str | None = None,
    validation_status: str | None = None,
    active_only: bool = False,
    limit: int = 500,
    db: Session = Depends(get_db),
) -> list[FindingResponse]:
    """Retrieve findings filtered by target, scan_id, severity, OWASP edition, category, confidence, or status."""
    findings = finding_service.list_findings(
        db=db,
        target_id=target_id,
        scan_id=scan_id,
        severity=severity,
        owasp_edition=owasp_edition,
        owasp_category_code=owasp_category,
        confidence=confidence,
        validation_status=validation_status,
        active_only=active_only,
        limit=limit,
    )
    return [
        FindingResponse(
            id=f.id,
            target_id=f.target_id,
            scan_id=f.scan_id,
            detection_rule_id=f.detection_rule_id,
            technical_issue_type=f.technical_issue_type,
            title=f.title,
            severity=f.severity,
            confidence=f.confidence,
            validation_status=f.validation_status,
            first_seen_at=f.first_seen_at,
            last_seen_at=f.last_seen_at,
            evidence=f.evidence,
            remediation_recommendations=f.remediation_recommendations,
            references=f.references,
            status_history=f.status_history,
            category_mappings=[
                FindingCategoryMappingResponse(
                    id=m.id,
                    edition_identifier=m.edition_identifier,
                    category_identifier=m.category_identifier,
                    owasp_edition=m.edition_identifier,
                    owasp_category_code=m.category_identifier,
                    owasp_category_title=m.owasp_category_title or m.category_identifier,
                    justification=m.justification,
                )
                for m in f.category_mappings
            ],
        )
        for f in findings
    ]


@router.post(
    "/seed-baseline",
    summary="Seed Baseline Findings Dataset",
    description="Loads official baseline findings, category mappings, and technical observations.",
)
def seed_baseline(
    force: bool = False,
    db: Session = Depends(get_db),
):
    """Seed baseline dataset on demand."""
    from app.services.seed_service import BaselineSeedService
    from app.models.db.finding import Finding
    seeded = BaselineSeedService.seed_baseline_findings(db, force=force)
    total = db.query(Finding).count()
    return {"status": "ok", "seeded": seeded, "message": BaselineSeedService.last_status, "total_findings": total}


@router.get(
    "/stats/owasp-summary",
    response_model=OWASPFindingsSummaryResponse,
    summary="Get Findings Breakdown Grouped by OWASP Category",
)
def get_owasp_summary(
    edition: str = "2025",
    db: Session = Depends(get_db),
) -> OWASPFindingsSummaryResponse:
    """Aggregate finding counts and severity distributions mapped to an OWASP Top 10 edition."""
    stmt = (
        select(FindingCategoryMapping)
        .options(selectinload(FindingCategoryMapping.finding))
        .where(FindingCategoryMapping.edition_identifier == edition)
    )
    mappings = list(db.scalars(stmt).all())

    cat_counts: dict[str, dict] = defaultdict(lambda: {"title": "", "count": 0, "severities": defaultdict(int)})

    for m in mappings:
        code = m.category_identifier
        cat_counts[code]["title"] = m.owasp_category_title or m.category_identifier
        cat_counts[code]["count"] += 1
        if m.finding:
            cat_counts[code]["severities"][m.finding.severity] += 1

    summaries = [
        OWASPCategoryCount(
            category_code=code,
            category_title=data["title"],
            finding_count=data["count"],
            severity_breakdown=dict(data["severities"]),
        )
        for code, data in sorted(cat_counts.items())
    ]

    return OWASPFindingsSummaryResponse(
        edition=edition,
        total_findings=sum(s.finding_count for s in summaries),
        category_summaries=summaries,
    )


@router.get(
    "/{finding_id}/evidence",
    summary="Get Full Authentic Forensic Evidence Bundle for a Finding",
)
def get_finding_evidence(
    finding_id: str,
    db: Session = Depends(get_db),
):
    """Return complete real evidence: affected URLs, all tools scanned, corroborating tools, and full scanner outputs."""
    f = finding_service.get_finding_by_id(db, finding_id)
    if not f:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"error": "Not Found", "message": f"Finding '{finding_id}' not found."},
        )

    asset = db.get(AuthorizedAsset, f.target_id)
    scan_job = db.get(ScanJob, f.scan_id) if f.scan_id else None
    ev = dict(f.evidence or {})
    v2_scan_id = ev.get("v2_scan_id") or (
        (scan_job.scan_metadata or {}).get("v2_scan_id") if scan_job else None
    )

    v2_scan = db.get(OWASPv2Scan, v2_scan_id) if v2_scan_id else None
    tools_scanned: list[dict] = []
    tool_evidence_records: list[dict] = []

    if v2_scan_id:
        exec_rows = list(
            db.scalars(
                select(OWASPv2ToolExecution)
                .where(OWASPv2ToolExecution.v2_scan_id == v2_scan_id)
                .order_by(OWASPv2ToolExecution.phase_number, OWASPv2ToolExecution.created_at)
            ).all()
        )
        orig_ids = set(ev.get("originating_execution_ids") or [])
        contrib_names = set(ev.get("contributing_tools") or ev.get("contributing_scripts") or [])
        cves = list(ev.get("cves") or [])

        for r in exec_rows:
            tools_scanned.append(
                {
                    "id": r.id,
                    "tool_name": r.tool_name,
                    "category": r.category,
                    "phase_number": r.phase_number,
                    "phase_name": r.phase_name,
                    "status": r.status,
                    "command_display": r.command_display,
                    "duration_seconds": float(r.duration_seconds or 0.0),
                    "exit_code": r.exit_code,
                    "findings_extracted": int(r.findings_extracted or 0),
                    "skip_reason": r.skip_reason or "",
                }
            )
            if r.id in orig_ids or (not orig_ids and r.tool_name in contrib_names):
                rec = _build_tool_evidence_record_from_db(r, ev, cves)
                # Return unabbreviated full raw scanner output from OWASPv2ToolExecution
                rec["stdout"] = r.stdout or ""
                rec["stderr"] = r.stderr or ""
                rec["stdout_length"] = len(r.stdout or "")
                tool_evidence_records.append(rec)

    if not tool_evidence_records:
        tool_evidence_records = list(ev.get("tool_evidence_records") or [])
    if not tools_scanned:
        tools_scanned = list(ev.get("tools_scanned") or [])

    affected_urls = extract_affected_urls(
        ev,
        fallback_target_url=ev.get("target_url") or (asset.canonical_url if asset else ""),
        asset=asset,
    )
    contributing_tools = list(
        dict.fromkeys(
            [
                *(ev.get("contributing_tools") or ev.get("contributing_scripts") or []),
                *[r.get("tool_name") for r in tool_evidence_records if r.get("tool_name")],
            ]
        )
    )

    return {
        "finding_id": f.id,
        "scan_id": f.scan_id,
        "v2_scan_id": v2_scan_id,
        "source_label": ev.get("source_label")
        or ("OWASP Pipeline V2" if v2_scan_id else "Kali Pentester"),
        "target": {
            "id": asset.id if asset else f.target_id,
            "canonical_url": asset.canonical_url if asset else (ev.get("target_url") or ""),
            "host": asset.host if asset else (ev.get("target_host") or ""),
            "port": asset.port if asset else ev.get("target_port"),
            "scheme": asset.scheme if asset else "",
            "resolved_ips": asset.resolved_ips if asset else ([ev["resolved_ip"]] if ev.get("resolved_ip") else []),
        },
        "scan_summary": {
            "status": v2_scan.status if v2_scan else (scan_job.status if scan_job else "COMPLETED"),
            "started_at": (v2_scan.started_at.isoformat() if v2_scan and v2_scan.started_at else (scan_job.started_at.isoformat() if scan_job and scan_job.started_at else None)),
            "completed_at": (v2_scan.completed_at.isoformat() if v2_scan and v2_scan.completed_at else (scan_job.completed_at.isoformat() if scan_job and scan_job.completed_at else None)),
            "duration_seconds": float(v2_scan.duration_seconds) if v2_scan else 0.0,
            "total_tools_scanned": len(tools_scanned),
        },
        "affected_urls": affected_urls,
        "primary_tool": ev.get("primary_tool") or (contributing_tools[0] if contributing_tools else ""),
        "contributing_tools": contributing_tools,
        "tool_evidence_records": tool_evidence_records,
        "tools_scanned": tools_scanned,
        "cves": list(ev.get("cves") or []),
        "cwes": list(ev.get("cwes") or []),
        "matched_excerpt": ev.get("matched_excerpt") or "",
        "detection_mode": ev.get("detection_mode") or "",
        "raw_evidence": ev,
    }


@router.get(
    "/{finding_id}",
    response_model=FindingResponse,
    summary="Get Finding Details by ID",
)
def get_finding(
    finding_id: str,
    db: Session = Depends(get_db),
) -> FindingResponse:
    """Retrieve full details of a finding including concrete evidence and OWASP mappings."""
    f = finding_service.get_finding_by_id(db, finding_id)
    if not f:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"error": "Not Found", "message": f"Finding '{finding_id}' not found."},
        )
    return FindingResponse(
        id=f.id,
        target_id=f.target_id,
        scan_id=f.scan_id,
        detection_rule_id=f.detection_rule_id,
        technical_issue_type=f.technical_issue_type,
        title=f.title,
        severity=f.severity,
        confidence=f.confidence,
        validation_status=f.validation_status,
        first_seen_at=f.first_seen_at,
        last_seen_at=f.last_seen_at,
        evidence=f.evidence,
        remediation_recommendations=f.remediation_recommendations,
        references=f.references,
        status_history=f.status_history,
        category_mappings=[
            FindingCategoryMappingResponse(
                id=m.id,
                owasp_edition=m.owasp_edition,
                owasp_category_code=m.owasp_category_code,
                owasp_category_title=m.owasp_category_title,
                justification=m.justification,
            )
            for m in f.category_mappings
        ],
    )


@router.patch(
    "/{finding_id}/status",
    response_model=FindingResponse,
    summary="Update Finding Validation Status",
    responses={
        status.HTTP_400_BAD_REQUEST: {"model": ErrorResponse},
        status.HTTP_404_NOT_FOUND: {"model": ErrorResponse},
    },
)
def update_status(
    finding_id: str,
    request: FindingStatusUpdateRequest,
    db: Session = Depends(get_db),
) -> FindingResponse:
    """Transition a finding's validation status (e.g. to FALSE_POSITIVE or MITIGATED)."""
    try:
        f = finding_service.update_finding_status(
            db=db,
            finding_id=finding_id,
            new_status=request.validation_status,
            actor=request.actor,
            note=request.note,
        )
        return FindingResponse(
            id=f.id,
            target_id=f.target_id,
            scan_id=f.scan_id,
            detection_rule_id=f.detection_rule_id,
            technical_issue_type=f.technical_issue_type,
            title=f.title,
            severity=f.severity,
            confidence=f.confidence,
            validation_status=f.validation_status,
            first_seen_at=f.first_seen_at,
            last_seen_at=f.last_seen_at,
            evidence=f.evidence,
            remediation_recommendations=f.remediation_recommendations,
            references=f.references,
            status_history=f.status_history,
            category_mappings=[
                FindingCategoryMappingResponse(
                    id=m.id,
                    edition_identifier=m.edition_identifier,
                    category_identifier=m.category_identifier,
                    owasp_edition=m.edition_identifier,
                    owasp_category_code=m.category_identifier,
                    owasp_category_title=m.owasp_category_title or m.category_identifier,
                    justification=m.justification,
                )
                for m in f.category_mappings
            ],
        )
    except SentinelException as exc:
        code = status.HTTP_404_NOT_FOUND if exc.code == "FINDING_NOT_FOUND" else status.HTTP_400_BAD_REQUEST
        raise HTTPException(
            status_code=code,
            detail={"error": "Finding Error", "code": exc.code, "message": exc.message},
        ) from exc
