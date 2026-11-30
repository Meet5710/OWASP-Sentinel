"""OWASP Pipeline V2 — Shared Finding Classification & Full Forensic Evidence Persistence.

Used by both OWASPv2Orchestrator (progressively after each tool finishes, as
well as final reconciliation) and single-tool Kali Pentester executions.

Zero fabricated fields: every finding stores affected URLs/endpoints, tool
execution provenance, exact commands, exit codes, durations, corroborating
multi-tool records, and authentic raw tool output alongside OWASP 2003–2025
classifications.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.models.db.asset import AuthorizedAsset
from app.models.db.finding import Finding, FindingCategoryMapping, TechnicalObservation
from app.models.db.owasp_v2 import OWASPv2ToolExecution
from app.services.owasp_v2.finding_verifier import VerifiedFinding
from app.services.owasp_v2.owasp_mapper import classify_verified_finding

_SEV_RANK = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
_CONF_RANK = {"TENTATIVE": 0, "FIRM": 1, "CERTAIN": 2}
_STATUS_RANK = {"UNVERIFIED": 0, "INFORMATIONAL": 1, "POTENTIAL": 2, "CONFIRMED": 3}

# Cap raw stdout stored directly inside JSON column while DB tool execution holds full up to 1 MB
_MAX_EMBEDDED_STDOUT = 120_000
_MAX_EMBEDDED_STDERR = 30_000


def extract_affected_urls(
    evidence: dict[str, Any],
    fallback_target_url: str = "",
    asset: AuthorizedAsset | None = None,
) -> list[str]:
    """Extract all concrete affected URLs/endpoints/service addresses from tool evidence."""
    urls: list[str] = []
    seen: set[str] = set()

    def _add(val: Any) -> None:
        if not val:
            return
        s = str(val).strip()
        if not s or s in seen:
            return
        seen.add(s)
        urls.append(s)

    for key in ("affected_urls", "urls", "endpoints", "vulnerable_urls", "paths"):
        items = evidence.get(key)
        if isinstance(items, list):
            for item in items:
                if isinstance(item, dict):
                    _add(item.get("url") or item.get("matched_at") or item.get("path"))
                else:
                    _add(item)

    for key in ("matched_at", "vulnerable_url", "target_url", "canonical_url", "url", "endpoint"):
        _add(evidence.get(key))

    # Nested item lists from content discovery / web scanners
    for item in (evidence.get("findings") or []) if isinstance(evidence.get("findings"), list) else []:
        if isinstance(item, dict):
            _add(item.get("url") or item.get("matched_at") or item.get("path"))

    # Open service ports formatted cleanly with host/scheme
    if isinstance(evidence.get("open_ports"), list) and asset:
        for p in evidence["open_ports"]:
            if isinstance(p, dict) and p.get("port"):
                port_num = int(p["port"])
                svc = p.get("service") or ("https" if port_num == 443 else "http" if port_num == 80 else "tcp")
                _add(f"{svc}://{asset.host}:{port_num}")

    # URLs embedded inside raw matched lines
    for line_list_key in ("raw_lines", "matched_lines", "sample_lines", "examples"):
        lines = evidence.get(line_list_key)
        if isinstance(lines, list):
            for line in lines[:30]:
                for m in re.findall(r"https?://[^\s'\"<>]+", str(line)):
                    _add(m)

    if asset and asset.canonical_url:
        _add(asset.canonical_url)
    elif fallback_target_url:
        _add(fallback_target_url)

    return urls[:100]


def _extract_matched_excerpt(evidence: dict[str, Any], stdout: str, cve_ids: list[str]) -> str:
    """Build a focused proof excerpt highlighting exactly why the tool reported this finding."""
    lines: list[str] = []
    for k in ("matched_at", "nse_script", "details", "matched_pattern", "observed_value", "raw_line"):
        v = evidence.get(k)
        if v:
            lines.append(f"{k}: {v}")
    for k in ("raw_lines", "missing_headers", "header_lines", "vuln_lines", "subdomains", "open_ports", "findings", "cves"):
        v = evidence.get(k)
        if isinstance(v, list) and v:
            preview = "\n  - ".join(str(x) for x in v[:20])
            lines.append(f"{k} ({len(v)}):\n  - {preview}")
    if cve_ids and not evidence.get("cves"):
        lines.append(f"cves: {', '.join(cve_ids[:20])}")

    if lines:
        return "\n".join(lines)
    if stdout:
        return "\n".join(stdout.splitlines()[:40])
    return ""


def _build_tool_evidence_record_from_db(
    row: OWASPv2ToolExecution,
    finding_evidence: dict[str, Any],
    cve_ids: list[str],
) -> dict[str, Any]:
    stdout_text = row.stdout or ""
    stderr_text = row.stderr or ""
    return {
        "execution_id": row.id,
        "tool_name": row.tool_name,
        "category": row.category,
        "phase_number": row.phase_number,
        "phase_name": row.phase_name,
        "command": row.command_display or " ".join(row.command_args or []),
        "tool_version": row.tool_version or "",
        "target_used": row.target_used or "",
        "status": row.status,
        "exit_code": row.exit_code,
        "started_at": row.start_time.isoformat() if row.start_time else None,
        "completed_at": row.end_time.isoformat() if row.end_time else None,
        "duration_seconds": float(row.duration_seconds or 0.0),
        "stdout_length": len(stdout_text),
        "stdout": stdout_text[:_MAX_EMBEDDED_STDOUT],
        "stderr": stderr_text[:_MAX_EMBEDDED_STDERR],
        "matched_excerpt": _extract_matched_excerpt(finding_evidence, stdout_text, cve_ids),
    }


def _merge_tool_records(
    existing_records: list[dict[str, Any]],
    incoming_records: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    by_key: dict[str, dict[str, Any]] = {}
    ordered: list[dict[str, Any]] = []
    for rec in [*existing_records, *incoming_records]:
        if not isinstance(rec, dict) or not rec.get("tool_name"):
            continue
        k = str(rec.get("execution_id") or rec.get("tool_name"))
        if k not in by_key:
            by_key[k] = rec
            ordered.append(rec)
        else:
            # Prefer fuller record if stdout length grew
            if len(str(rec.get("stdout") or "")) > len(str(by_key[k].get("stdout") or "")):
                idx = ordered.index(by_key[k])
                by_key[k] = rec
                ordered[idx] = rec
    return ordered


def persist_verified_findings_for_scan(
    db: Session,
    verified_findings: list[VerifiedFinding],
    target_id: str,
    scan_job_id: str | None,
    v2_scan_id: str | None = None,
    source_label: str = "OWASP Pipeline V2",
    tool_records_override: list[dict[str, Any]] | None = None,
) -> tuple[list[Finding], dict[str, list[dict[str, Any]]]]:
    """Classify VerifiedFindings across OWASP 2003–2025 and upsert full real evidence without duplication."""
    persisted: list[Finding] = []
    findings_by_2025: dict[str, list[dict[str, Any]]] = {}
    if not scan_job_id or not verified_findings:
        return persisted, findings_by_2025

    now = datetime.now(timezone.utc)
    asset = db.get(AuthorizedAsset, target_id)

    # Load all tool execution records belonging to this V2 scan so every corroborating tool
    # and the complete list of scanned tools are stored accurately.
    db_exec_by_id: dict[str, OWASPv2ToolExecution] = {}
    tools_scanned_snapshot: list[dict[str, Any]] = []
    if v2_scan_id:
        scan_exec_rows = list(
            db.scalars(
                select(OWASPv2ToolExecution)
                .where(OWASPv2ToolExecution.v2_scan_id == v2_scan_id)
                .order_by(OWASPv2ToolExecution.phase_number, OWASPv2ToolExecution.created_at)
            ).all()
        )
        for r in scan_exec_rows:
            db_exec_by_id[r.id] = r
            tools_scanned_snapshot.append(
                {
                    "tool_name": r.tool_name,
                    "phase_number": r.phase_number,
                    "phase_name": r.phase_name,
                    "status": r.status,
                    "duration_seconds": float(r.duration_seconds or 0.0),
                    "findings_extracted": int(r.findings_extracted or 0),
                }
            )
    elif tool_records_override:
        for tr in tool_records_override:
            tools_scanned_snapshot.append(
                {
                    "tool_name": tr.get("tool_name", ""),
                    "phase_number": tr.get("phase_number", 0),
                    "phase_name": tr.get("phase_name", "KALI_SINGLE_TOOL"),
                    "status": tr.get("status", "COMPLETED"),
                    "duration_seconds": float(tr.get("duration_seconds") or 0.0),
                    "findings_extracted": len(verified_findings),
                }
            )

    existing_rows = list(
        db.scalars(
            select(Finding)
            .options(selectinload(Finding.category_mappings))
            .where(Finding.scan_id == scan_job_id, Finding.target_id == target_id)
        ).all()
    )
    by_issue_type: dict[str, Finding] = {f.technical_issue_type: f for f in existing_rows}

    for vf in verified_findings:
        classification = classify_verified_finding(
            technical_issue_type=vf.technical_issue_type,
            issue_category=vf.issue_category,
            title=vf.title,
            description=vf.description,
            contributing_tools=vf.contributing_tools,
            requires_manual_review=vf.requires_manual_review,
        )
        short_2025 = classification.primary_2025_code.split(":")[0].upper()
        findings_by_2025.setdefault(short_2025, []).append(
            {
                "title": vf.title,
                "severity": vf.severity,
                "verification_status": vf.verification_status,
                "tools": vf.contributing_tools,
            }
        )

        # Gather complete authentic tool execution records for this finding
        tool_evidence_records: list[dict[str, Any]] = []
        for exec_id in vf.originating_execution_ids:
            db_row = db_exec_by_id.get(exec_id)
            if db_row is not None:
                tool_evidence_records.append(
                    _build_tool_evidence_record_from_db(db_row, vf.evidence, vf.cve_ids)
                )
        if not tool_evidence_records and tool_records_override:
            for tr in tool_records_override:
                if tr.get("tool_name") in vf.contributing_tools or len(tool_records_override) == 1:
                    rec_copy = dict(tr)
                    rec_copy.setdefault(
                        "matched_excerpt",
                        _extract_matched_excerpt(
                            vf.evidence, str(tr.get("stdout") or ""), vf.cve_ids
                        ),
                    )
                    tool_evidence_records.append(rec_copy)

        fallback_url = (
            tool_evidence_records[0].get("target_used", "") if tool_evidence_records else ""
        )
        affected_urls = extract_affected_urls(vf.evidence, fallback_target_url=fallback_url, asset=asset)

        rule_id = f"OWASP-V2-{short_2025}"
        remediation_text = vf.remediation or (
            f"Review and remediate '{vf.title}' mapped to "
            f"{classification.primary_2025_code} ({classification.primary_2025_title})."
        )

        ev_payload: dict[str, Any] = {
            **vf.evidence,
            **({"v2_scan_id": v2_scan_id} if v2_scan_id else {}),
            "evidence_version": 2,
            "source_label": source_label,
            "primary_tool": vf.primary_tool,
            "contributing_tools": list(vf.contributing_tools),
            "contributing_scripts": list(vf.contributing_tools),
            "scripts_count": len(vf.contributing_tools),
            "originating_execution_ids": list(vf.originating_execution_ids),
            "affected_urls": affected_urls,
            "target_url": asset.canonical_url if asset else (affected_urls[0] if affected_urls else fallback_url),
            "target_host": asset.host if asset else "",
            "target_port": asset.port if asset else None,
            "resolved_ip": (asset.resolved_ips[0] if asset and asset.resolved_ips else None),
            "tool_evidence_records": tool_evidence_records,
            "tools_scanned": tools_scanned_snapshot,
            "primary_2025_code": classification.primary_2025_code,
            "primary_2025_title": classification.primary_2025_title,
            "detection_mode": classification.detection_mode,
            "cves": list(vf.cve_ids),
            "cwes": list(vf.cwe_ids),
            "matched_excerpt": _extract_matched_excerpt(
                vf.evidence,
                str(tool_evidence_records[0].get("stdout") or "") if tool_evidence_records else "",
                vf.cve_ids,
            ),
            "lineage_analysis": {
                "primary_risk_theme": classification.theme_name,
                "theme_id": classification.theme_id,
                "primary_2025_code": classification.primary_2025_code,
                "primary_2025_title": classification.primary_2025_title,
                "lineage_rationale": classification.lineage_rationale,
                "historical_evolution": classification.historical_evolution,
            },
        }

        issue_key = vf.technical_issue_type[:100]
        existing = by_issue_type.get(issue_key)

        if existing is not None:
            prev_ev = dict(existing.evidence or {})
            merged_tools = list(
                dict.fromkeys([*(prev_ev.get("contributing_tools") or prev_ev.get("contributing_scripts") or []), *vf.contributing_tools])
            )
            merged_execs = list(
                dict.fromkeys([*(prev_ev.get("originating_execution_ids") or []), *vf.originating_execution_ids])
            )
            merged_urls = list(
                dict.fromkeys([*(prev_ev.get("affected_urls") or []), *affected_urls])
            )[:100]
            merged_cves = list(dict.fromkeys([*(prev_ev.get("cves") or []), *vf.cve_ids]))
            merged_cwes = list(dict.fromkeys([*(prev_ev.get("cwes") or []), *vf.cwe_ids]))
            merged_tool_records = _merge_tool_records(
                prev_ev.get("tool_evidence_records") or [],
                tool_evidence_records,
            )

            existing.evidence = {
                **prev_ev,
                **ev_payload,
                "contributing_tools": merged_tools,
                "contributing_scripts": merged_tools,
                "scripts_count": len(merged_tools),
                "originating_execution_ids": merged_execs,
                "affected_urls": merged_urls,
                "tool_evidence_records": merged_tool_records,
                "tools_scanned": tools_scanned_snapshot or prev_ev.get("tools_scanned") or [],
                "cves": merged_cves,
                "cwes": merged_cwes,
            }
            if _SEV_RANK.get(vf.severity, 0) > _SEV_RANK.get(existing.severity, 0):
                existing.severity = vf.severity
            if _CONF_RANK.get(vf.confidence_score, 0) > _CONF_RANK.get(existing.confidence, 0):
                existing.confidence = vf.confidence_score
            if _STATUS_RANK.get(vf.verification_status, 0) > _STATUS_RANK.get(existing.validation_status, 0):
                existing.validation_status = vf.verification_status
            existing.last_seen_at = now
            if vf.references:
                existing.references = list(dict.fromkeys([*(existing.references or []), *vf.references]))

            existing_map_keys = {
                (m.edition_identifier, m.category_identifier) for m in existing.category_mappings
            }
            for em in classification.edition_mappings:
                if (em.edition, em.category_code) not in existing_map_keys:
                    db.add(
                        FindingCategoryMapping(
                            finding_id=existing.id,
                            edition_identifier=em.edition,
                            category_identifier=em.category_code,
                            owasp_category_title=em.category_title,
                            justification=em.justification,
                        )
                    )
                    existing_map_keys.add((em.edition, em.category_code))

            persisted.append(existing)
            continue

        obs = TechnicalObservation(
            scan_id=scan_job_id,
            target_id=target_id,
            rule_id=rule_id,
            technical_issue_type=issue_key,
            title=vf.title[:255],
            severity=vf.severity,
            confidence=vf.confidence_score,
            evidence=ev_payload,
            remediation=remediation_text[:2000],
            references=vf.references or ["https://owasp.org/Top10/"],
        )
        db.add(obs)
        db.flush()

        scan_ref = f" in scan {v2_scan_id}" if v2_scan_id else ""
        finding = Finding(
            target_id=target_id,
            scan_id=scan_job_id,
            observation_id=obs.id,
            detection_rule_id=rule_id,
            technical_issue_type=issue_key,
            title=vf.title[:255],
            severity=vf.severity,
            confidence=vf.confidence_score,
            validation_status=vf.verification_status,
            first_seen_at=now,
            last_seen_at=now,
            evidence=ev_payload,
            remediation_recommendations=remediation_text,
            references=vf.references or ["https://owasp.org/Top10/"],
            status_history=[
                {
                    "status": vf.verification_status,
                    "timestamp": now.isoformat(),
                    "actor": source_label,
                    "note": (
                        f"Evidence-based detection{scan_ref} "
                        f"via {', '.join(vf.contributing_tools)} ({classification.detection_mode})."
                    ),
                }
            ],
        )
        db.add(finding)
        db.flush()

        for em in classification.edition_mappings:
            db.add(
                FindingCategoryMapping(
                    finding_id=finding.id,
                    edition_identifier=em.edition,
                    category_identifier=em.category_code,
                    owasp_category_title=em.category_title,
                    justification=em.justification,
                )
            )
        by_issue_type[issue_key] = finding
        persisted.append(finding)

    db.commit()
    return persisted, findings_by_2025
