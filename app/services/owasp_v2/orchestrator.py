"""OWASP Pipeline V2 — Controlled Sequential 15-Phase Orchestrator.

Coordinates all 15 phases sequentially without asyncio.gather() fan-out:
  Tool 1 -> Finish -> Save Output -> Tool 2 -> Finish -> Save Output -> ...

Individual tool failures or timeouts never abort the overall scan, and
every finding persists with full provenance back to its originating tool
execution and multi-edition OWASP classification (2003–2025).
"""

from __future__ import annotations

import logging
import shlex
import socket
import ssl
import time
from datetime import datetime, timezone
from typing import Any

import requests
from sqlalchemy import func, select

from app.db.session import SessionLocal
from app.kali_bridge import (
    collect_report_payload_on_kali,
    extract_output_roots_from_execution,
    run_tool_on_kali,
)
from app.models.db.asset import AuthorizedAsset
from app.models.db.finding import Finding, FindingCategoryMapping, TechnicalObservation
from app.models.db.owasp_v2 import OWASPv2Scan
from app.models.db.scan import ScanJob
from app.services.audit_service import record_audit_event
from app.services.owasp_v2.applicability import (
    TargetInfo,
    check_tool_applicability,
    enrich_target_from_output,
    parse_target,
)
from app.services.owasp_v2.coverage_manager import compute_coverage_from_execution
from app.services.owasp_v2.dependency_manager import DependencyManager, PipelinePhase
from app.services.owasp_v2.finding_persistence import persist_verified_findings_for_scan
from app.services.owasp_v2.finding_verifier import VerifiedFinding, verify_and_deduplicate
from app.services.owasp_v2.output_collector import OutputCollector
from app.services.owasp_v2.owasp_mapper import classify_verified_finding
from app.services.owasp_v2.result_parser import ParsedFinding, parse_tool_output
from app.services.owasp_v2.scan_state import ScanStateManager
from app.services.owasp_v2.tool_executor import (
    ToolExecutionRecord,
    create_skipped_record,
    execute_tool_sequentially,
)
from app.services.owasp_v2.tool_registry import TOOL_REGISTRY

logger = logging.getLogger("sentinel.owasp_v2.orchestrator")


class OWASPv2Orchestrator:
    """Runs one complete OWASP Pipeline V2 assessment sequentially."""

    def __init__(self, v2_scan_id: str) -> None:
        self.v2_scan_id = v2_scan_id
        self.state = ScanStateManager(v2_scan_id, total_tools=TOOL_REGISTRY.total_tools)
        self.collector = OutputCollector(v2_scan_id)
        self.dep_manager = DependencyManager()

    def run(self) -> dict[str, Any]:
        """Execute all 15 phases synchronously in controlled sequential order."""
        started_mono = time.monotonic()

        with SessionLocal() as db:
            v2_scan = db.get(OWASPv2Scan, self.v2_scan_id)
            if not v2_scan:
                logger.error("[V2] OWASPv2Scan '%s' not found.", self.v2_scan_id)
                return {"error": f"Scan '{self.v2_scan_id}' not found."}

            now = datetime.now(timezone.utc)
            v2_scan.status = "RUNNING"
            v2_scan.started_at = now
            v2_scan.total_tools = TOOL_REGISTRY.total_tools
            v2_scan.waiting_tools = TOOL_REGISTRY.total_tools
            if v2_scan.scan_job_id:
                sj = db.get(ScanJob, v2_scan.scan_job_id)
                if sj:
                    sj.status = "RUNNING"
                    sj.started_at = now
            db.commit()

            target_raw = v2_scan.target_input
            allow_intrusive = v2_scan.allow_intrusive
            asset_id = v2_scan.target_id
            scope_id = v2_scan.scope_grant_id
            scan_job_id = v2_scan.scan_job_id

            try:
                # ----------------------------------------------------------
                # PHASE 1: Target Validation
                # ----------------------------------------------------------
                self.state.set_phase(PipelinePhase.TARGET_VALIDATION, db)
                target_info, installed_map = self._run_phase_1_validation(
                    target_raw=target_raw,
                    allow_intrusive=allow_intrusive,
                )
                v2_scan.normalized_target = target_info.to_dict()
                db.commit()
                self.dep_manager.mark_phase_completed(PipelinePhase.TARGET_VALIDATION)
                self.state.mark_phase_completed(PipelinePhase.TARGET_VALIDATION)

                # ----------------------------------------------------------
                # PHASES 2–12: Sequential Tool Execution Phases
                # ----------------------------------------------------------
                all_candidates: list[ParsedFinding] = []
                tool_exec_summaries: list[dict[str, Any]] = []
                cancelled = False

                for phase in (
                    PipelinePhase.NETWORK_RECON,
                    PipelinePhase.SUBDOMAIN_DISCOVERY,
                    PipelinePhase.PORT_AND_SERVICE_ENUM,
                    PipelinePhase.TECHNOLOGY_IDENTIFICATION,
                    PipelinePhase.WEB_CONTENT_ENUMERATION,
                    PipelinePhase.SECURITY_MISCONFIG_ASSESSMENT,
                    PipelinePhase.VULNERABILITY_DETECTION,
                    PipelinePhase.INJECTION_ASSESSMENT,
                    PipelinePhase.AUTHENTICATION_ASSESSMENT,
                    PipelinePhase.CRYPTOGRAPHIC_ASSESSMENT,
                    PipelinePhase.SPECIALIZED_ASSESSMENT,
                ):
                    if self.state.is_cancelled(db):
                        cancelled = True
                        break

                    self.state.set_phase(phase, db)
                    deps_ok, deps_reason = self.dep_manager.are_phase_dependencies_met(phase)

                    phase_tools = TOOL_REGISTRY.get_phase_tools(phase)
                    for tool in phase_tools:
                        if self.state.is_cancelled(db):
                            cancelled = True
                            break

                        tool_meta = installed_map.get(tool.name, {"installed": True})
                        is_installed = bool(tool_meta.get("installed", True))

                        if not deps_ok:
                            applicable, reason = False, deps_reason
                        else:
                            applicable, reason = check_tool_applicability(
                                tool=tool,
                                target_info=target_info,
                                completed_phases=self.dep_manager.completed_phases,
                                installed_in_kali=is_installed,
                            )

                        if not applicable:
                            skip_rec = create_skipped_record(
                                tool_name=tool.name,
                                category=tool.category,
                                phase_number=int(phase),
                                phase_name=phase.name,
                                target_used=target_info.raw_input,
                                reason=reason,
                            )
                            self.collector.save_tool_execution(db, skip_rec, findings_extracted=0)
                            tool_exec_summaries.append({
                                "tool_name": tool.name,
                                "status": "SKIPPED",
                                "phase": phase.name,
                                "skip_reason": reason,
                            })
                            self.state.record_tool_outcome("SKIPPED", 0, db)
                            continue

                        if self.state.is_tool_skipped(tool.name, db):
                            user_skip_rec = create_skipped_record(
                                tool_name=tool.name,
                                category=tool.category,
                                phase_number=int(phase),
                                phase_name=phase.name,
                                target_used=target_info.raw_input,
                                reason="Manually skipped by user before tool start.",
                            )
                            self.collector.save_tool_execution(db, user_skip_rec, findings_extracted=0)
                            tool_exec_summaries.append({
                                "tool_name": tool.name,
                                "status": "SKIPPED",
                                "phase": phase.name,
                                "skip_reason": user_skip_rec.skip_reason,
                            })
                            self.state.record_tool_outcome("SKIPPED", 0, db)
                            continue

                        # Prepare subdomains file inside sentinel_kali right before subjack if needed
                        if tool.name == "subjack" and target_info.discovered_subdomains:
                            self._stage_subdomains_file(target_info.discovered_subdomains)

                        # Record RUNNING tool execution immediately so UI shows active tool row + Skip button
                        self.state.mark_tool_running(tool.name, db)
                        argv = TOOL_REGISTRY.build_command_argv(tool, target_info)
                        target_for_tool = (
                            target_info.base_url
                            if tool.target_type.value == "url"
                            else (target_info.source_path or target_info.image_ref or target_info.hostname)
                        )
                        running_rec = ToolExecutionRecord(
                            tool_name=tool.name,
                            category=tool.category,
                            phase_number=int(phase),
                            phase_name=phase.name,
                            target_used=target_for_tool,
                            command_args=list(argv),
                            command_display=shlex.join(argv),
                            start_time=datetime.now(timezone.utc),
                            status="RUNNING",
                            timeout_seconds=int(tool.timeout_seconds or 0),
                        )
                        self.collector.save_tool_execution(db, running_rec, findings_extracted=0)

                        exec_rec = execute_tool_sequentially(
                            tool_name=tool.name,
                            category=tool.category,
                            phase_number=int(phase),
                            phase_name=phase.name,
                            binary_name=tool.binary_name,
                            version_args=tool.version_args,
                            command_args=argv,
                            target_used=target_for_tool,
                            timeout_seconds=tool.timeout_seconds,
                            is_cancelled_fn=lambda: self.state.is_cancelled(db),
                            is_skipped_fn=lambda t=tool.name: self.state.is_tool_skipped(t, db),
                        )

                        # Save raw output immediately to obtain DB execution ID
                        db_exec = self.collector.save_tool_execution(db, exec_rec, findings_extracted=0)

                        # Enrich TargetInfo from output even if timed out or skipped with partial output
                        if exec_rec.stdout:
                            enrich_target_from_output(target_info, tool.name, exec_rec.stdout)

                        # Parse structured findings and persist incrementally so OWASP Findings updates live
                        parsed_from_tool: list[ParsedFinding] = []
                        should_parse = exec_rec.status in ("COMPLETED", "TIMEOUT", "SKIPPED") or (
                            exec_rec.status == "FAILED" and exec_rec.exit_code in (1, 2)
                        )
                        if should_parse:
                            roots = extract_output_roots_from_execution(
                                exec_rec.command_display,
                                exec_rec.stdout or "",
                                exec_rec.stderr or "",
                            )
                            parse_payload = (
                                collect_report_payload_on_kali(roots, exec_rec.stdout or "")
                                if roots
                                else (exec_rec.stdout or "")
                            )
                            if parse_payload:
                                parsed_from_tool = parse_tool_output(
                                    tool_name=tool.name,
                                    stdout=parse_payload,
                                    target=target_info.raw_input,
                                    tool_execution_id=db_exec.id,
                                )
                            all_candidates.extend(parsed_from_tool)
                            if parsed_from_tool:
                                db_exec.findings_extracted = len(parsed_from_tool)
                                db.commit()
                                if scan_job_id:
                                    verified_tool = verify_and_deduplicate(parsed_from_tool)
                                    persist_verified_findings_for_scan(
                                        db=db,
                                        verified_findings=verified_tool,
                                        target_id=asset_id,
                                        scan_job_id=scan_job_id,
                                        v2_scan_id=self.v2_scan_id,
                                        source_label="OWASP Pipeline V2",
                                    )

                        tool_exec_summaries.append({
                            "tool_name": tool.name,
                            "status": exec_rec.status,
                            "phase": phase.name,
                            "duration_seconds": exec_rec.duration_seconds,
                            "findings_extracted": len(parsed_from_tool),
                        })
                        if scan_job_id and parsed_from_tool:
                            live_persisted_total = int(
                                db.scalar(
                                    select(func.count(Finding.id)).where(Finding.scan_id == scan_job_id)
                                )
                                or 0
                            )
                            self.state.record_tool_outcome(exec_rec.status, findings_delta=0, db=db)
                            self.state.set_findings_count(live_persisted_total, db=db)
                        else:
                            self.state.record_tool_outcome(
                                exec_rec.status,
                                findings_delta=len(parsed_from_tool) if not scan_job_id else 0,
                                db=db,
                            )

                        if exec_rec.status == "CANCELLED":
                            cancelled = True
                            break

                    if cancelled:
                        break
                    self.dep_manager.mark_phase_completed(phase)
                    self.state.mark_phase_completed(phase)

                # ----------------------------------------------------------
                # PHASE 13: Finding Verification & Deduplication
                # ----------------------------------------------------------
                self.state.set_phase(PipelinePhase.FINDING_VERIFICATION, db)
                verified_findings = verify_and_deduplicate(all_candidates)
                self.dep_manager.mark_phase_completed(PipelinePhase.FINDING_VERIFICATION)
                self.state.mark_phase_completed(PipelinePhase.FINDING_VERIFICATION)

                # ----------------------------------------------------------
                # PHASE 14: OWASP Classification (2003–2025, 2025 Primary) & Persistence
                # ----------------------------------------------------------
                self.state.set_phase(PipelinePhase.OWASP_CLASSIFICATION, db)
                persisted_findings, findings_by_2025_id = self._persist_classified_findings(
                    db=db,
                    verified_findings=verified_findings,
                    target_id=asset_id,
                    scan_job_id=scan_job_id,
                    v2_scan_id=self.v2_scan_id,
                    target_raw=target_raw,
                )
                self.dep_manager.mark_phase_completed(PipelinePhase.OWASP_CLASSIFICATION)
                self.state.mark_phase_completed(PipelinePhase.OWASP_CLASSIFICATION)

                # ----------------------------------------------------------
                # PHASE 15: Final Report & Separated Coverage Generation
                # ----------------------------------------------------------
                self.state.set_phase(PipelinePhase.FINAL_REPORT_GENERATION, db)
                coverage_2025 = compute_coverage_from_execution(
                    tool_executions=tool_exec_summaries,
                    findings_by_2025_id=findings_by_2025_id,
                    edition="2025",
                )
                total_duration = round(time.monotonic() - started_mono, 2)
                completed_at = datetime.now(timezone.utc)

                final_status = "CANCELLED" if (cancelled or self.state.is_cancelled(db)) else "COMPLETED"
                non_info_count = sum(
                    1 for vf in verified_findings if vf.verification_status != "INFORMATIONAL"
                )

                v2_scan.status = final_status
                v2_scan.completed_at = completed_at
                v2_scan.duration_seconds = total_duration
                v2_scan.findings_count = len(persisted_findings)
                v2_scan.waiting_tools = 0 if final_status == "COMPLETED" else self.state.waiting_tools
                v2_scan.coverage_snapshot = coverage_2025
                v2_scan.execution_summary = {
                    "target": target_raw,
                    "normalized_target": target_info.to_dict(),
                    "duration_seconds": total_duration,
                    "total_findings_persisted": len(persisted_findings),
                    "security_findings_count": non_info_count,
                    "informational_findings_count": len(persisted_findings) - non_info_count,
                    "tool_execution_coverage": coverage_2025["tool_execution_coverage"],
                    "owasp_2025_status_counts": coverage_2025["owasp_assessment_coverage"]["status_counts"],
                }

                if scan_job_id:
                    sj = db.get(ScanJob, scan_job_id)
                    if sj:
                        sj.status = final_status
                        sj.completed_at = completed_at
                        sj.total_checks = TOOL_REGISTRY.total_tools
                        sj.failed_checks = non_info_count
                        sj.passed_checks = coverage_2025["tool_execution_coverage"]["executed_tools_count"]
                        sj.scan_metadata = {
                            **(sj.scan_metadata or {}),
                            "pipeline": "owasp-v2",
                            "v2_scan_id": self.v2_scan_id,
                            "duration_seconds": total_duration,
                            "findings_count": len(persisted_findings),
                        }

                asset = db.get(AuthorizedAsset, asset_id)
                if asset and final_status == "COMPLETED":
                    asset.last_assessed_at = completed_at

                db.commit()

                record_audit_event(
                    db=db,
                    event_type="OWASP_V2_SCAN_FINISHED",
                    actor="owasp-v2-orchestrator",
                    target_id=asset_id,
                    scope_id=scope_id,
                    description=(
                        f"OWASP Pipeline V2 {final_status} for '{target_raw}' in {total_duration}s: "
                        f"{coverage_2025['tool_execution_coverage']['executed_tools_count']} tools succeeded, "
                        f"{coverage_2025['tool_execution_coverage']['skipped_tools_count']} skipped, "
                        f"{len(persisted_findings)} findings persisted."
                    ),
                    metadata={
                        "v2_scan_id": self.v2_scan_id,
                        "status": final_status,
                        "duration_seconds": total_duration,
                        "findings_count": len(persisted_findings),
                    },
                )

                self.dep_manager.mark_phase_completed(PipelinePhase.FINAL_REPORT_GENERATION)
                self.state.mark_phase_completed(PipelinePhase.FINAL_REPORT_GENERATION)
                self.state.set_final_status(final_status, findings_count=len(persisted_findings), db=db)

                return {
                    "v2_scan_id": self.v2_scan_id,
                    "status": final_status,
                    "duration_seconds": total_duration,
                    "findings_count": len(persisted_findings),
                    "coverage": coverage_2025,
                }

            except Exception as exc:
                logger.exception("[V2] Pipeline scan '%s' crashed: %s", self.v2_scan_id, exc)
                completed_at = datetime.now(timezone.utc)
                v2_scan.status = "FAILED"
                v2_scan.completed_at = completed_at
                v2_scan.duration_seconds = round(time.monotonic() - started_mono, 2)
                v2_scan.error_message = str(exc)[:2000]
                if scan_job_id:
                    sj = db.get(ScanJob, scan_job_id)
                    if sj:
                        sj.status = "FAILED"
                        sj.completed_at = completed_at
                        sj.error_message = str(exc)[:1000]
                db.commit()
                self.state.set_final_status("FAILED", db=db)
                return {"v2_scan_id": self.v2_scan_id, "status": "FAILED", "error": str(exc)}

    def _run_phase_1_validation(
        self,
        target_raw: str,
        allow_intrusive: bool,
    ) -> tuple[TargetInfo, dict[str, dict[str, Any]]]:
        """Resolve DNS, verify HTTP/HTTPS/TLS reachability, and inspect Kali binaries/keys."""
        info = parse_target(target_raw, allow_intrusive=allow_intrusive)

        # DNS resolution if domain
        if info.is_domain and info.hostname:
            try:
                addr_info = socket.getaddrinfo(info.hostname, info.port or 80, socket.AF_INET, socket.SOCK_STREAM)
                ips = sorted({str(item[4][0]) for item in addr_info})
                if ips:
                    info.resolved_ips = ips
                    info.primary_ip = ips[0]
            except OSError:
                pass

        # Real HTTP/HTTPS probe to confirm reachability and scheme
        if info.is_url and info.base_url:
            try:
                r = requests.head(info.base_url, timeout=8, allow_redirects=True, verify=False)  # noqa: S501
                info.web_reachable = r.status_code < 600
                if info.is_https:
                    info.tls_reachable = True
            except Exception:
                try:
                    r = requests.get(info.base_url, timeout=8, allow_redirects=True, verify=False)  # noqa: S501
                    info.web_reachable = r.status_code < 600
                    if info.is_https:
                        info.tls_reachable = True
                except Exception:
                    pass

        # Direct TLS handshake check if hostname & port
        if info.hostname and info.port and not info.tls_reachable:
            try:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                with socket.create_connection((info.hostname, info.port), timeout=4) as sock:
                    with ctx.wrap_socket(sock, server_hostname=info.hostname):
                        info.tls_reachable = True
            except Exception:
                pass

        # Verify actual executables inside sentinel_kali
        installed_map = TOOL_REGISTRY.verify_executables_in_kali()

        # Check Shodan/Censys API key configuration inside sentinel_kali
        try:
            key_probe = run_tool_on_kali(
                'sh -c \'[ -s /root/.shodan/api_key ] && echo "shodan"; '
                '[ -n "$SHODAN_API_KEY" ] && echo "shodan"; '
                '[ -s /root/.config/censys/censys.cfg ] && echo "censys"; '
                '[ -n "$CENSYS_API_ID" ] && echo "censys"\'',
                timeout=8,
            )
            for line in (key_probe.get("stdout") or "").splitlines():
                k = line.strip().lower()
                if k:
                    info.configured_api_keys.add(k)
        except Exception:
            pass

        return info, installed_map

    def _stage_subdomains_file(self, subdomains: list[str]) -> None:
        """Write discovered subdomains to /tmp/v2_subdomains.txt inside sentinel_kali for subjack."""
        import base64
        payload = base64.b64encode("\n".join(subdomains[:500]).encode("utf-8")).decode("ascii")
        run_tool_on_kali(
            f'sh -c "printf %s {payload} | base64 -d > /tmp/v2_subdomains.txt"',
            timeout=10,
        )

    def _persist_classified_findings(
        self,
        db,
        verified_findings: list[VerifiedFinding],
        target_id: str,
        scan_job_id: str | None,
        v2_scan_id: str,
        target_raw: str,
    ) -> tuple[list[Finding], dict[str, list[dict[str, Any]]]]:
        """Classify every VerifiedFinding across OWASP 2003–2025 and persist/reconcile without overwriting history."""
        return persist_verified_findings_for_scan(
            db=db,
            verified_findings=verified_findings,
            target_id=target_id,
            scan_job_id=scan_job_id,
            v2_scan_id=v2_scan_id,
            source_label="OWASP Pipeline V2",
        )

