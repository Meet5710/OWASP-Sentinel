"""Comprehensive test suite for OWASP Pipeline V2 and legacy decommissioning."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import pytest

from app.api.v1.endpoints.kali import TOOL_CATALOG
from app.core.celery_app import celery_app
from app.models.db.asset import AuthorizedAsset
from app.models.db.organization import Organization
from app.models.db.owasp_v2 import OWASPv2Scan, OWASPv2ToolExecution
from app.models.db.scope import ScopeGrant
from app.services.owasp_v2.applicability import (
    check_tool_applicability,
    enrich_target_from_output,
    parse_target,
)
from app.services.owasp_v2.coverage_manager import compute_coverage_from_execution
from app.services.owasp_v2.dependency_manager import DependencyManager, PHASE_SPECS, PipelinePhase
from app.services.owasp_v2.finding_verifier import verify_and_deduplicate
from app.services.owasp_v2.orchestrator import OWASPv2Orchestrator
from app.services.owasp_v2.owasp_mapper import classify_verified_finding
from app.services.owasp_v2.result_parser import ParsedFinding, parse_tool_output
from app.services.owasp_v2.tool_executor import ToolExecutionRecord
from app.services.owasp_v2.tool_registry import TOOL_REGISTRY


def _seed_authorized_target(
    db_session,
    url: str = "https://juice-shop.example.org/",
    host: str = "juice-shop.example.org",
    port: int = 443,
    scheme: str = "https",
    allow_private: bool = False,
    is_private: bool = False,
):
    org = Organization(name="Test Org", contact_email="sec@example.org")
    db_session.add(org)
    db_session.flush()

    now = datetime.now(timezone.utc)
    scope = ScopeGrant(
        organization_id=org.id,
        scope_code="SCOPE-V2-TEST",
        title="V2 Authorized Test Scope",
        authorized_by="sec@example.org",
        valid_from=now - timedelta(days=1),
        valid_until=now + timedelta(days=30),
        is_active=True,
        allow_private_ips=allow_private,
        allowed_protocols=["http", "https"],
        allowed_ports=[80, 443, 3000, 8080],
    )
    db_session.add(scope)
    db_session.flush()

    asset = AuthorizedAsset(
        organization_id=org.id,
        scope_grant_id=scope.id,
        target_input=url,
        canonical_url=url,
        host=host,
        scheme=scheme,
        port=port,
        path="/",
        asset_type="URL",
        is_ip_address=False,
        is_private_ip=is_private,
        resolved_ips=["93.184.216.34"] if not is_private else ["172.18.0.10"],
        approval_status="APPROVED",
    )
    db_session.add(asset)
    db_session.commit()
    return asset, scope


def test_legacy_pipeline_completely_decommissioned(client):
    """Verify legacy pipeline files, Celery tasks, and API routes are removed."""
    root = Path(__file__).resolve().parent.parent
    assert not (root / "app" / "services" / "pipeline.py").exists()
    assert not (root / "app" / "services" / "analyzer.py").exists()
    assert not (root / "app" / "worker" / "tasks.py").exists()

    # Old endpoint cannot be invoked
    resp = client.post("/api/v1/kali/full-pipeline-scan", json={"target": "https://example.com"})
    assert resp.status_code == 404

    # Only V2 Celery task registered
    assert "owasp_v2.run_pipeline" in celery_app.tasks
    assert "app.worker.tasks.run_full_pipeline_task" not in celery_app.tasks

    # asyncio.gather must not be imported or called in V2 orchestrator
    import ast
    orch_src = (root / "app" / "services" / "owasp_v2" / "orchestrator.py").read_text(encoding="utf-8")
    tree = ast.parse(orch_src)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            assert all(alias.name != "asyncio" for alias in node.names)
        if isinstance(node, ast.ImportFrom):
            assert node.module != "asyncio"
        if isinstance(node, ast.Attribute):
            assert node.attr != "gather"


def test_registry_77_tool_parity_and_15_phases():
    """All 77 Kali catalog tools (including XSRFProbe Tool #77) must be present in TOOL_REGISTRY across 15 phases."""
    cat_names = {t["name"].lower() for tools in TOOL_CATALOG.values() for t in tools}
    v2_names = {t.name.lower() for t in TOOL_REGISTRY.all_tools}
    assert len(cat_names) == 77
    assert len(v2_names) == 77
    assert "xsrfprobe" in cat_names and "xsrfprobe" in v2_names
    assert cat_names == v2_names
    assert len(PHASE_SPECS) == 15

    dep_mgr = DependencyManager()
    ok, _ = dep_mgr.are_phase_dependencies_met(PipelinePhase.PORT_AND_SERVICE_ENUM)
    assert not ok
    dep_mgr.mark_phase_completed(PipelinePhase.TARGET_VALIDATION)
    dep_mgr.mark_phase_completed(PipelinePhase.NETWORK_RECON)
    ok_after, _ = dep_mgr.are_phase_dependencies_met(PipelinePhase.PORT_AND_SERVICE_ENUM)
    assert ok_after


def test_intelligent_applicability_and_skip_reasons():
    """Verify tools are skipped with exact reasons when target doesn't match."""
    info = parse_target("http://172.18.0.10:3000")
    info.web_reachable = True
    info.port_scan_completed = True
    info.open_ports = {3000}

    # Local binary tool -> SKIPPED
    ok, reason = check_tool_applicability(TOOL_REGISTRY.get("gdb"), info, set())
    assert not ok and "local ELF binary" in reason

    # WPScan without WordPress -> SKIPPED
    ok, reason = check_tool_applicability(TOOL_REGISTRY.get("wpscan"), info, set())
    assert not ok and "WordPress" in reason

    # Enrich with WordPress -> now applicable
    enrich_target_from_output(info, "whatweb", "WordPress 6.4 wp-content detected")
    ok, _ = check_tool_applicability(TOOL_REGISTRY.get("wpscan"), info, set())
    assert ok

    # SMBMap when port 445 not open -> SKIPPED
    ok, reason = check_tool_applicability(TOOL_REGISTRY.get("smbmap"), info, set())
    assert not ok and "139, 445" in reason

    # Testssl on HTTP-only -> SKIPPED
    ok, reason = check_tool_applicability(TOOL_REGISTRY.get("testssl.sh"), info, set())
    assert not ok and "TLS" in reason

    # Trivy/Trufflehog on web app -> SKIPPED
    ok, reason = check_tool_applicability(TOOL_REGISTRY.get("trivy"), info, set())
    assert not ok and "container image" in reason
    ok, reason = check_tool_applicability(TOOL_REGISTRY.get("trufflehog"), info, set())
    assert not ok and "Git repository" in reason

    # Subfinder on IP -> SKIPPED
    ok, reason = check_tool_applicability(TOOL_REGISTRY.get("subfinder"), info, set())
    assert not ok and "IP" in reason


def test_parsers_and_evidence_verification_negative_and_positive():
    """Verify positive findings require evidence and negative/keyword-only output produces 0 false positives."""
    # Negative case: sqlmap banner/message mentioning 'parameter' without injection proof
    neg_sqlmap = "[INFO] testing connection to the target URL\n[WARNING] all tested parameters do not appear to be injectable"
    assert parse_tool_output("sqlmap", neg_sqlmap, "http://test/", "exec-1") == []

    # Negative case: nikto 0 items
    neg_nikto = "+ Target IP: 10.0.0.1\n+ 0 error(s) and 0 item(s) reported on remote host"
    assert parse_tool_output("nikto", neg_nikto, "http://test/", "exec-2") == []

    # Positive case: sqlmap confirmed injection + nuclei JSONL + dalfox
    pos_sqlmap = (
        "Parameter: id (GET)\n"
        "    Type: boolean-based blind\n"
        "    Title: AND boolean-based blind - WHERE or HAVING clause\n"
        "    Payload: id=1 AND 1234=1234\n"
        "back-end DBMS: SQLite\n"
    )
    pos_nuclei = '{"template-id":"cors-misconfig","info":{"name":"CORS Misconfiguration","severity":"high","tags":["cors"]},"matched-at":"http://test/api"}\n'
    cands = (
        parse_tool_output("sqlmap", pos_sqlmap, "http://test/", "exec-3")
        + parse_tool_output("nuclei", pos_nuclei, "http://test/", "exec-4")
    )
    # Also inject a false-positive candidate and an evidence-less unverified candidate
    cands.append(ParsedFinding(
        tool_name="custom", tool_execution_id="exec-5",
        technical_issue_type="NO_VULN_FP", issue_category="misconfiguration",
        title="False positive test", description="0 vulnerabilities found",
        severity="LOW", initial_confidence="POTENTIAL",
        evidence={"note": "0 vulnerabilities found"},
    ))
    cands.append(ParsedFinding(
        tool_name="custom", tool_execution_id="exec-6",
        technical_issue_type="EMPTY_EV_TEST", issue_category="misconfiguration",
        title="Missing evidence", description="No proof",
        severity="LOW", initial_confidence="CONFIRMED",
        evidence={},
    ))

    verified = verify_and_deduplicate(cands)
    by_type = {v.technical_issue_type: v for v in verified}
    assert "NO_VULN_FP" not in by_type  # FALSE_POSITIVE filtered
    assert by_type["EMPTY_EV_TEST"].verification_status == "UNVERIFIED"
    assert by_type["SQL_INJECTION_ID_GET_"].verification_status == "CONFIRMED"
    assert by_type["NUCLEI_CORS_MISCONFIG"].verification_status == "CONFIRMED"

    # Verify OWASP 2003-2025 classification
    sqli_owasp = classify_verified_finding(
        "SQL_INJECTION_ID_GET_", "injection",
        by_type["SQL_INJECTION_ID_GET_"].title,
        by_type["SQL_INJECTION_ID_GET_"].description,
        ["sqlmap"],
    )
    assert sqli_owasp.primary_2025_code == "A05:2025"
    editions_mapped = {m.edition for m in sqli_owasp.edition_mappings}
    assert {"2025", "2021", "2017", "2013", "2003"}.issubset(editions_mapped)


def test_coverage_manager_statuses_and_separation():
    """Coverage Matrix must separate Tool Execution Coverage from OWASP Assessment Coverage."""
    tool_execs = [
        {"tool_name": "nmap", "status": "COMPLETED"},
        {"tool_name": "nikto", "status": "COMPLETED"},
        {"tool_name": "sqlmap", "status": "FAILED"},
        {"tool_name": "dalfox", "status": "TIMEOUT"},
        {"tool_name": "testssl.sh", "status": "SKIPPED"},
    ]
    findings_by_2025 = {
        "A02": [{"title": "Missing headers", "verification_status": "CONFIRMED"}],
    }
    cov = compute_coverage_from_execution(tool_execs, findings_by_2025, edition="2025")
    tec = cov["tool_execution_coverage"]
    assert tec["executed_tools_count"] == 2
    assert tec["failed_tools_count"] == 1
    assert tec["timeout_tools_count"] == 1
    assert tec["skipped_tools_count"] == 1

    cats = {c["category_code"]: c["coverage_status"] for c in cov["owasp_assessment_coverage"]["categories"]}
    assert cats["A02:2025"] == "FINDINGS_DETECTED"
    assert cats["A05:2025"] == "PARTIALLY_TESTED"  # nikto completed, sqlmap FAILED, dalfox TIMEOUT
    assert cats["A06:2025"] == "MANUAL_REVIEW_REQUIRED"
    assert cats["A04:2025"] == "PARTIALLY_TESTED"  # nmap completed, testssl skipped

    # When every executed tool for a category fails/times out, status must be TOOL_FAILED
    cov_fail = compute_coverage_from_execution(
        [{"tool_name": "sqlmap", "status": "FAILED"}, {"tool_name": "dalfox", "status": "TIMEOUT"}],
        {},
        edition="2025",
    )
    cats_fail = {c["category_code"]: c["coverage_status"] for c in cov_fail["owasp_assessment_coverage"]["categories"]}
    assert cats_fail["A05:2025"] == "TOOL_FAILED"
    assert cats_fail["A01:2025"] == "NOT_TESTED"


def test_v2_api_auth_ssrf_and_dispatch(client, db_session):
    """V2 API enforces auth, SSRF, creates V2 scan record, and blocks legacy endpoint."""
    # Unauthorized target rejected
    r_unauth = client.post("/api/v1/owasp-v2/scan", json={"target": "https://not-authorized.example.com/"})
    assert r_unauth.status_code == 403

    # Authorized target accepted & dispatches only V2
    asset, _ = _seed_authorized_target(db_session)
    with patch("app.api.v1.endpoints.owasp_v2.state_store.is_redis_available", return_value=False), \
         patch("app.api.v1.endpoints.owasp_v2.threading.Thread") as mock_thread:
        r_ok = client.post("/api/v1/owasp-v2/scan", json={"target": asset.canonical_url})
        assert r_ok.status_code == 202
        data = r_ok.json()
        assert data["scan_id"]
        mock_thread.return_value.start.assert_called_once()

        # Status endpoint returns V2 telemetry
        r_stat = client.get(f"/api/v1/owasp-v2/scan/{data['scan_id']}")
        assert r_stat.status_code == 200
        assert r_stat.json()["total_tools"] == 77

        # Scans history endpoint returns enriched persisted scan record
        r_hist = client.get("/api/v1/owasp-v2/scans")
        assert r_hist.status_code == 200
        hist_rows = r_hist.json()
        assert len(hist_rows) >= 1
        row = next(item for item in hist_rows if item["scan_id"] == data["scan_id"])
        assert row["target"] == asset.canonical_url
        assert row["target_id"] == asset.id
        assert "total_tools" in row and row["total_tools"] == 77
        assert "current_phase" in row
        assert "waiting_tools" in row

        # Cancel endpoint updates status
        r_cancel = client.post(f"/api/v1/owasp-v2/scan/{data['scan_id']}/cancel")
        assert r_cancel.status_code == 200
        assert r_cancel.json()["cancel_requested"] is True


def test_sequential_execution_failure_and_timeout_isolation(db_session):
    """Verify tools execute strictly sequentially (no concurrency) and failures/timeouts do not erase prior outputs."""
    asset, scope = _seed_authorized_target(db_session)
    from app.models.db.scan import ScanJob
    from app.models.db.finding import Finding
    sj = ScanJob(target_id=asset.id, scope_grant_id=scope.id, status="PENDING", total_checks=77)
    db_session.add(sj)
    db_session.flush()
    v2_scan = OWASPv2Scan(
        scan_job_id=sj.id,
        target_id=asset.id,
        scope_grant_id=scope.id,
        target_input=asset.canonical_url,
        status="PENDING",
        total_tools=77,
    )
    db_session.add(v2_scan)
    db_session.commit()

    active_calls = 0
    max_concurrent_calls = 0
    call_order: list[str] = []

    def fake_exec(
        tool_name, category, phase_number, phase_name,
        binary_name, version_args, command_args, target_used,
        timeout_seconds, is_cancelled_fn=None, is_skipped_fn=None,
    ):
        nonlocal active_calls, max_concurrent_calls
        active_calls += 1
        max_concurrent_calls = max(max_concurrent_calls, active_calls)
        call_order.append(tool_name)
        try:
            if tool_name == "nmap":
                return ToolExecutionRecord(
                    tool_name=tool_name, category=category, phase_number=phase_number,
                    phase_name=phase_name, target_used=target_used,
                    command_args=command_args, command_display=" ".join(command_args),
                    status="COMPLETED", exit_code=0,
                    stdout="80/tcp open http nginx/1.24.0\n443/tcp open https\n21/tcp open ftp\n",
                    duration_seconds=1.2,
                )
            if tool_name == "nikto":
                return ToolExecutionRecord(
                    tool_name=tool_name, category=category, phase_number=phase_number,
                    phase_name=phase_name, target_used=target_used,
                    command_args=command_args, command_display=" ".join(command_args),
                    status="TIMEOUT", timeout_hit=True, partial_results_preserved=True,
                    stdout="+ The anti-clickjacking X-Frame-Options header is not present.\n",
                    error_message="Exceeded timeout", duration_seconds=float(timeout_seconds or 300),
                )
            if tool_name == "nuclei":
                return ToolExecutionRecord(
                    tool_name=tool_name, category=category, phase_number=phase_number,
                    phase_name=phase_name, target_used=target_used,
                    command_args=command_args, command_display=" ".join(command_args),
                    status="FAILED", exit_code=1, error_message="Simulated tool crash",
                    duration_seconds=0.5,
                )
            return ToolExecutionRecord(
                tool_name=tool_name, category=category, phase_number=phase_number,
                phase_name=phase_name, target_used=target_used,
                command_args=command_args, command_display=" ".join(command_args),
                status="COMPLETED", exit_code=0, stdout="", duration_seconds=0.1,
            )
        finally:
            active_calls -= 1

    installed_all = {t.name: {"installed": True} for t in TOOL_REGISTRY.all_tools}
    with patch("app.services.owasp_v2.orchestrator.SessionLocal", return_value=db_session), \
         patch.object(db_session, "close"), \
         patch("app.services.owasp_v2.orchestrator.TOOL_REGISTRY.verify_executables_in_kali", return_value=installed_all), \
         patch("app.services.owasp_v2.orchestrator.execute_tool_sequentially", side_effect=fake_exec), \
         patch("app.services.owasp_v2.orchestrator.run_tool_on_kali", return_value={"stdout": "", "stderr": "", "returncode": 0}):
        # Prevent HTTP probe in phase 1
        with patch("app.services.owasp_v2.orchestrator.requests.head", side_effect=OSError("offline")), \
             patch("app.services.owasp_v2.orchestrator.requests.get", side_effect=OSError("offline")):
            orch = OWASPv2Orchestrator(v2_scan.id)
            res = orch.run()

    assert max_concurrent_calls == 1  # Strictly sequential!
    assert call_order.index("nmap") < call_order.index("nikto") < call_order.index("nuclei")
    assert res["status"] == "COMPLETED"
    # Verify failed/timeout tools did NOT wipe prior nmap output or nikto partial output
    rows = {r.tool_name: r for r in db_session.query(OWASPv2ToolExecution).filter_by(v2_scan_id=v2_scan.id).all()}
    assert len(rows) == 77
    assert rows["nmap"].status == "COMPLETED" and "21/tcp open ftp" in rows["nmap"].stdout
    assert rows["nikto"].status == "TIMEOUT" and rows["nikto"].partial_results_preserved is True
    assert rows["nuclei"].status == "FAILED"
    assert rows["gdb"].status == "SKIPPED" and "local ELF binary" in rows["gdb"].skip_reason
    assert rows["wpscan"].status == "SKIPPED" and "WordPress" in rows["wpscan"].skip_reason

    persisted_findings = db_session.query(Finding).filter_by(scan_id=sj.id).all()
    assert len(persisted_findings) >= 2  # FTP exposed (A01) + Missing Security Headers (A02 from nikto partial output)
    for pf in persisted_findings:
        assert len(pf.category_mappings) >= 1
        assert any(m.edition_identifier == "2025" for m in pf.category_mappings)


def test_per_tool_skip_continues_pipeline_and_single_kali_persists(client, db_session):
    """Verify per-tool Skip terminates only that tool cleanly and single-tool Kali runs persist findings."""
    from app.models.db.finding import Finding
    from app.models.db.scan import ScanJob

    asset, scope = _seed_authorized_target(db_session, url="https://skip-test.example.org/", host="skip-test.example.org")
    sj = ScanJob(target_id=asset.id, scope_grant_id=scope.id, status="PENDING", total_checks=77)
    db_session.add(sj)
    db_session.flush()
    v2_scan = OWASPv2Scan(
        scan_job_id=sj.id,
        target_id=asset.id,
        scope_grant_id=scope.id,
        target_input=asset.canonical_url,
        status="PENDING",
        total_tools=77,
    )
    db_session.add(v2_scan)
    db_session.commit()

    # Call skip endpoint for dnsenum before/during execution
    r_skip = client.post(f"/api/v1/owasp-v2/scan/{v2_scan.id}/tool/dnsenum/skip")
    assert r_skip.status_code == 200
    assert r_skip.json()["skip_requested"] is True

    def fake_exec(
        tool_name, category, phase_number, phase_name,
        binary_name, version_args, command_args, target_used,
        timeout_seconds, is_cancelled_fn=None, is_skipped_fn=None,
    ):
        if is_skipped_fn and is_skipped_fn():
            return ToolExecutionRecord(
                tool_name=tool_name, category=category, phase_number=phase_number,
                phase_name=phase_name, target_used=target_used,
                command_args=command_args, command_display=" ".join(command_args),
                status="SKIPPED", skip_reason="Manually skipped by user during execution.",
                duration_seconds=0.2,
            )
        stdout = "80/tcp open http nginx/1.24.0\n21/tcp open ftp\n" if tool_name == "nmap" else ""
        return ToolExecutionRecord(
            tool_name=tool_name, category=category, phase_number=phase_number,
            phase_name=phase_name, target_used=target_used,
            command_args=command_args, command_display=" ".join(command_args),
            status="COMPLETED", exit_code=0, stdout=stdout, duration_seconds=0.1,
        )

    installed_all = {t.name: {"installed": True} for t in TOOL_REGISTRY.all_tools}
    with patch("app.services.owasp_v2.orchestrator.SessionLocal", return_value=db_session), \
         patch.object(db_session, "close"), \
         patch("app.services.owasp_v2.orchestrator.TOOL_REGISTRY.verify_executables_in_kali", return_value=installed_all), \
         patch("app.services.owasp_v2.orchestrator.execute_tool_sequentially", side_effect=fake_exec), \
         patch("app.services.owasp_v2.orchestrator.run_tool_on_kali", return_value={"stdout": "", "stderr": "", "returncode": 0}), \
         patch("app.services.owasp_v2.orchestrator.requests.head", side_effect=OSError("offline")), \
         patch("app.services.owasp_v2.orchestrator.requests.get", side_effect=OSError("offline")):
        orch = OWASPv2Orchestrator(v2_scan.id)
        res = orch.run()

    assert res["status"] == "COMPLETED"
    rows = {r.tool_name: r for r in db_session.query(OWASPv2ToolExecution).filter_by(v2_scan_id=v2_scan.id).all()}
    assert rows["dnsenum"].status == "SKIPPED"
    assert "Manually skipped" in rows["dnsenum"].skip_reason
    assert rows["nmap"].status == "COMPLETED"

    # Single-tool Kali execution also persists findings into OWASP Findings
    with patch(
        "app.api.v1.endpoints.kali.run_tool_on_kali",
        return_value={
            "stdout": "+ The anti-clickjacking X-Frame-Options header is not present.\n",
            "stderr": "",
            "returncode": 0,
            "elapsed_seconds": 0.4,
        },
    ):
        r_single = client.post(
            "/api/v1/kali/execute",
            json={"target": asset.canonical_url, "tool": "nikto", "extra_args": ""},
        )
        assert r_single.status_code == 200
        assert r_single.json()["findings_saved"] >= 1
        nikto_findings = db_session.query(Finding).filter_by(target_id=asset.id).all()
        assert len(nikto_findings) >= 2

        # Verify brand-new /api/v1/findings/{id}/evidence returns full authentic evidence
        v2_finding = next(
            f for f in nikto_findings if f.scan_id == sj.id and f.technical_issue_type == "OPEN_TCP_PORTS_INVENTORY"
        )
        r_ev = client.get(f"/api/v1/findings/{v2_finding.id}/evidence")
        assert r_ev.status_code == 200
        ev_data = r_ev.json()
        assert "nmap" in ev_data["contributing_tools"]
        assert any("80" in u or "skip-test.example.org" in u for u in ev_data["affected_urls"])
        assert len(ev_data["tool_evidence_records"]) >= 1
        assert "80/tcp open http" in ev_data["tool_evidence_records"][0]["stdout"]
        assert len(ev_data["tools_scanned"]) == 77

        single_finding = next(f for f in nikto_findings if f.scan_id != sj.id)
        r_single_ev = client.get(f"/api/v1/findings/{single_finding.id}/evidence")
        assert r_single_ev.status_code == 200
        s_ev = r_single_ev.json()
        assert "nikto" in s_ev["contributing_tools"]
        assert "X-Frame-Options" in s_ev["tool_evidence_records"][0]["stdout"]

        # Verify DELETE /api/v1/owasp-v2/scan/{scan_id} deletes history entry & tools cleanly
        deleted_scan_id = v2_scan.id
        r_del = client.delete(f"/api/v1/owasp-v2/scan/{deleted_scan_id}")
        assert r_del.status_code == 200
        assert r_del.json()["deleted"] is True
        db_session.expire_all()
        assert db_session.query(OWASPv2Scan).filter_by(id=deleted_scan_id).first() is None
        assert db_session.query(OWASPv2ToolExecution).filter_by(v2_scan_id=deleted_scan_id).count() == 0
        assert client.get(f"/api/v1/owasp-v2/scan/{deleted_scan_id}").status_code == 404


def test_xsrfprobe_tool_77_integration(client, db_session):
    """Verify XSRFProbe Tool #77 registration, safe flags, authorization enforcement, and semantic OWASP classification."""
    from app.kali_bridge import build_kali_command

    td = TOOL_REGISTRY.get("xsrfprobe")
    assert td is not None
    assert td.binary_name == "xsrfprobe"
    assert td.requires_intrusive_auth is True
    for flag in ("--crawl", "--max-urls", "200", "--max-depth", "5", "--crawl-timeout", "600", "--delay", "1", "--json", "-vv", "-o", "/tmp/xsrfprobe_out"):
        assert flag in td.command_args

    safe_cmd = build_kali_command("xsrfprobe", "https://example.org/login")
    assert "--crawl" in safe_cmd and "--max-urls 200" in safe_cmd and "--crawl-timeout 600" in safe_cmd and "--json" in safe_cmd

    # Single-tool execute MUST reject unauthorized arbitrary targets for xsrfprobe
    r_unauth = client.post(
        "/api/v1/kali/execute",
        json={"target": "https://arbitrary-unapproved.example.com", "tool": "xsrfprobe", "extra_args": ""},
    )
    assert r_unauth.status_code == 403

    # CLI parser maps findings according to actual characteristics (A01, A02, A07 — never A01-only)
    import json
    json_payload = json.dumps({
        "vulnerabilities": [
            {"type": "Missing Anti-CSRF Token on Form", "url": "https://example.org/transfer", "description": "State-changing form lacks anti-CSRF token"},
            {"type": "Missing SameSite Cookie Attribute", "url": "https://example.org/", "description": "Session cookie missing SameSite directive"},
            {"type": "Weak Token Entropy", "url": "https://example.org/settings", "description": "Predictable token entropy detected"},
        ]
    })
    parsed = parse_tool_output("xsrfprobe", json_payload, "https://example.org/", "exec-xsrf-1")
    cats = {p.issue_category for p in parsed}
    assert {"access_control", "misconfiguration", "authentication"} == cats
    verified = verify_and_deduplicate(parsed)
    owasp_codes = {
        classify_verified_finding(v.technical_issue_type, v.issue_category, v.title, v.description, v.contributing_tools).primary_2025_code
        for v in verified
    }
    assert {"A01:2025", "A02:2025", "A07:2025"} == owasp_codes


def test_kali_output_file_security_and_endpoints(client):
    """Verify /tmp path restriction, extraction from stdout, and View/Download endpoints."""
    from app.kali_bridge import extract_output_roots_from_execution, validate_kali_tmp_path

    assert validate_kali_tmp_path("/tmp/xsrfprobe_out/a.html") == "/tmp/xsrfprobe_out/a.html"
    with pytest.raises(ValueError):
        validate_kali_tmp_path("/etc/passwd")
    with pytest.raises(ValueError):
        validate_kali_tmp_path("/tmp/../etc/passwd")

    roots = extract_output_roots_from_execution(
        "xsrfprobe -u https://ex.com -o /tmp/xsrfprobe_out",
        "[*] Saved: /tmp/xsrfprobe_out/ex.com/ex.com-contact-get-img.html",
    )
    assert "/tmp/xsrfprobe_out" in roots
    assert "/tmp/xsrfprobe_out/ex.com/ex.com-contact-get-img.html" in roots

    # Endpoint rejects non-/tmp paths cleanly with HTTP 400
    r_bad = client.get("/api/v1/kali/files/content?path=/etc/passwd")
    assert r_bad.status_code == 400

    mock_file = {
        "path": "/tmp/xsrfprobe_out/ex.com/poc.html",
        "name": "poc.html",
        "size": 25,
        "mime_type": "text/html; charset=utf-8",
        "is_html": True,
        "is_json": False,
        "raw_bytes": b"<html><body>PoC</body></html>",
        "text": "<html><body>PoC</body></html>",
    }
    with patch("app.api.v1.endpoints.kali.read_kali_output_file", return_value=mock_file):
        r_view = client.get("/api/v1/kali/files/content?path=/tmp/xsrfprobe_out/ex.com/poc.html")
        assert r_view.status_code == 200
        assert r_view.json()["is_html"] is True
        assert "PoC" in r_view.json()["content"]

        r_dl = client.get("/api/v1/kali/files/content?path=/tmp/xsrfprobe_out/ex.com/poc.html&download=true")
        assert r_dl.status_code == 200
        assert "attachment; filename=\"poc.html\"" in r_dl.headers.get("content-disposition", "")
        assert b"PoC" in r_dl.content
