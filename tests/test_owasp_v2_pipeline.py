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


def test_registry_tool_parity_and_15_phases():
    """All 90 Kali catalog tools (original 77 + 13 verified tools) must be present in TOOL_REGISTRY across 15 phases."""
    cat_names = {t["name"].lower() for tools in TOOL_CATALOG.values() for t in tools}
    v2_names = {t.name.lower() for t in TOOL_REGISTRY.all_tools}
    assert len(cat_names) == 90
    assert len(v2_names) == 90
    assert TOOL_REGISTRY.total_tools == 90
    for expected in (
        "xsrfprobe", "wapiti", "sslyze", "ssrfmap", "kiterunner", "inql",
        "graphql-cop", "schemathesis", "semgrep", "gitleaks", "grype",
        "osv-scanner", "cloudfox", "kubescape",
    ):
        assert expected in cat_names and expected in v2_names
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
        assert r_stat.json()["total_tools"] == 90

        # Scans history endpoint returns enriched persisted scan record
        r_hist = client.get("/api/v1/owasp-v2/scans")
        assert r_hist.status_code == 200
        hist_rows = r_hist.json()
        assert len(hist_rows) >= 1
        row = next(item for item in hist_rows if item["scan_id"] == data["scan_id"])
        assert row["target"] == asset.canonical_url
        assert row["target_id"] == asset.id
        assert "total_tools" in row and row["total_tools"] == 90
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
    sj = ScanJob(target_id=asset.id, scope_grant_id=scope.id, status="PENDING", total_checks=90)
    db_session.add(sj)
    db_session.flush()
    v2_scan = OWASPv2Scan(
        scan_job_id=sj.id,
        target_id=asset.id,
        scope_grant_id=scope.id,
        target_input=asset.canonical_url,
        status="PENDING",
        total_tools=90,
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
    assert len(rows) == 90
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
    sj = ScanJob(target_id=asset.id, scope_grant_id=scope.id, status="PENDING", total_checks=90)
    db_session.add(sj)
    db_session.flush()
    v2_scan = OWASPv2Scan(
        scan_job_id=sj.id,
        target_id=asset.id,
        scope_grant_id=scope.id,
        target_input=asset.canonical_url,
        status="PENDING",
        total_tools=90,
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
        assert len(ev_data["tools_scanned"]) == 90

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


def test_expanded_arsenal_13_tools_applicability_argv_and_parsing(client):
    """Verify input-aware applicability, shell=False argv builders, and conservative evidence parsing for Tools #78-#90."""
    import json
    from app.services.owasp_v2.applicability import enrich_target_from_output
    from app.services.owasp_v2.dependency_manager import PipelinePhase

    # 1. Plain HTTPS web target skips local/SAST/cloud/GraphQL/SSRFmap tools cleanly
    web_info = parse_target("https://example.org/")
    web_info.web_reachable = True
    web_info.tls_reachable = True
    web_info.port_scan_completed = True
    web_info.open_ports = {80, 443}
    completed = set(PipelinePhase)

    for should_run in ("wapiti", "sslyze", "kiterunner"):
        ok, _ = check_tool_applicability(TOOL_REGISTRY.get(should_run), web_info, completed, True)
        assert ok, f"{should_run} should apply to HTTPS web target"

    for should_skip in ("semgrep", "gitleaks", "grype", "osv-scanner", "cloudfox", "kubescape", "ssrfmap", "inql", "graphql-cop", "schemathesis"):
        ok, reason = check_tool_applicability(TOOL_REGISTRY.get(should_skip), web_info, completed, True)
        assert not ok and reason, f"{should_skip} should be skipped cleanly for plain HTTPS web target"

    # 2. Enriching discovered GraphQL & OpenAPI routes enables API/GraphQL tools dynamically
    enrich_target_from_output(web_info, "kiterunner", "200 GET https://example.org/graphql\n200 GET https://example.org/openapi.json")
    assert web_info.is_graphql and web_info.graphql_urls and web_info.api_schema_urls
    for api_tool in ("inql", "graphql-cop", "schemathesis"):
        ok, _ = check_tool_applicability(TOOL_REGISTRY.get(api_tool), web_info, completed, True)
        assert ok

    # 3. Local source repository target enables SAST/secrets/OSV/grype/kubescape and uses safe argv arrays
    src_info = parse_target("/workspace/demo-repo")
    for src_tool in ("semgrep", "gitleaks", "osv-scanner", "grype", "kubescape"):
        td = TOOL_REGISTRY.get(src_tool)
        ok, _ = check_tool_applicability(td, src_info, completed, True)
        assert ok, f"{src_tool} should apply to local directory path"
        argv = TOOL_REGISTRY.build_command_argv(td, src_info)
        assert any("/workspace/demo-repo" in tok for tok in argv)

    # 4. SSRFmap rejects unauthorized arbitrary target on /kali/execute
    r_ssrf = client.post(
        "/api/v1/kali/execute",
        json={"target": "https://unapproved-ssrf.example.com", "tool": "ssrfmap", "extra_args": ""},
    )
    assert r_ssrf.status_code == 403

    # 5. Evidence parsers enforce CONFIRMED vs POTENTIAL vs INFORMATIONAL distinctions
    kr_out = json.dumps({"url": "https://example.org/api/v1/users", "status": 200, "method": "GET"})
    kr_parsed = parse_tool_output("kiterunner", kr_out, "https://example.org", "exec-kr")
    assert len(kr_parsed) == 1 and kr_parsed[0].initial_confidence == "INFORMATIONAL"

    grype_out = json.dumps({"matches": [{"vulnerability": {"id": "CVE-2025-1234", "severity": "High"}, "artifact": {"name": "openssl", "version": "1.1.1"}}]})
    grype_parsed = parse_tool_output("grype", grype_out, "debian:12", "exec-grype")
    assert len(grype_parsed) == 1 and grype_parsed[0].initial_confidence == "POTENTIAL"

    sslyze_out = json.dumps({
        "server_scan_results": [{
            "server_location": {"hostname": "example.org"},
            "scan_result": {"heartbleed": {"result": {"is_vulnerable_to_heartbleed": True}}},
        }]
    })
    ssl_parsed = parse_tool_output("sslyze", sslyze_out, "example.org:443", "exec-ssl")
    assert len(ssl_parsed) == 1 and ssl_parsed[0].initial_confidence == "CONFIRMED" and ssl_parsed[0].severity == "CRITICAL"

    gl_out = json.dumps([{"RuleID": "aws-access-token", "File": "config.py", "StartLine": 12, "Match": "REDACTED"}])
    gl_parsed = parse_tool_output("gitleaks", gl_out, ".", "exec-gl")
    assert len(gl_parsed) == 1 and gl_parsed[0].initial_confidence == "CONFIRMED"

    k8s_out = json.dumps({"summaryDetails": {"controls": {"C-0012": {"name": "Privileged container", "status": "failed", "scoreFactor": 8.0}}}})
    k8s_parsed = parse_tool_output("kubescape", k8s_out, "./k8s.yaml", "exec-k8s")
    assert len(k8s_parsed) == 1 and k8s_parsed[0].initial_confidence == "CONFIRMED" and k8s_parsed[0].severity == "HIGH"


def test_advanced_command_profiles_safety_and_redaction(client):
    """Verify shell-free Default/Deep/Custom argv profiles, unsupported flag fixes, secret redaction, and guardrails."""
    from unittest.mock import MagicMock
    from app.kali_bridge import build_kali_command_spec, redact_sensitive_output

    # SSLyze 6.3.1: never uses unsupported --regular, supports custom ports & IPv6
    s_def = build_kali_command_spec("sslyze", "example.org:8443", profile="default")
    assert s_def["shell"] is False and isinstance(s_def["argv"], list)
    assert "--regular" not in s_def["argv"]
    assert "example.org:8443" in s_def["argv"]
    s_v6 = build_kali_command_spec("sslyze", "2001:db8::1", profile="deep")
    assert "[2001:db8::1]:443" in s_v6["argv"] and "--mozilla_config=intermediate" in s_v6["argv"]

    # CloudFox 2.0.5: uses --outdir (not --out-dir), -o wide (not json), azure uses inventory (not all-checks)
    cf_aws = build_kali_command_spec("cloudfox", "aws", profile="default", cloud_profile="ro")
    assert "--outdir" in cf_aws["argv"] and "--out-dir" not in cf_aws["argv"] and "wide" in cf_aws["argv"] and "ro" in cf_aws["argv"]
    cf_az = build_kali_command_spec("cloudfox", "azure", profile="default")
    assert "azure" in cf_az["argv"] and "inventory" in cf_az["argv"] and "all-checks" not in cf_az["argv"]

    # Schemathesis 4.34.4: Default uses safe positive non-stateful checks; Deep enables stateful + all checks
    st_def = build_kali_command_spec("schemathesis", "https://api.example.org/openapi.json", profile="default")
    assert "stateful" not in " ".join(st_def["argv"])
    st_deep = build_kali_command_spec("schemathesis", "https://api.example.org/openapi.json", profile="deep")
    assert "--phases" in st_deep["argv"] and "examples,coverage,fuzzing,stateful" in st_deep["argv"]

    # Kiterunner 1.0.2: Default uses curated brute list, Deep uses cached apiroutes-260227
    kr_def = build_kali_command_spec("kiterunner", "https://api.example.org", profile="default")
    assert kr_def["argv"][:2] == ["kr", "brute"]
    kr_deep = build_kali_command_spec("kiterunner", "https://api.example.org", profile="deep")
    assert kr_deep["argv"][:2] == ["kr", "scan"] and "-A=apiroutes-260227:20000" in kr_deep["argv"]

    # Custom profile passes tokenized flags without shell interpolation
    cust = build_kali_command_spec("wapiti", "https://example.org", extra_args="-d 1 --scope url", profile="custom")
    assert cust["shell"] is False and cust["argv"] == ["wapiti", "-u", "https://example.org", "-d", "1", "--scope", "url"]

    # Secret redaction masks AWS keys, GitHub tokens, Bearer JWTs, PEM blocks
    raw = "AKIAIOSFODNN7EXAMPLE ghp_1234567890abcdefghijKL Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abcdef.ghijkl"
    red = redact_sensitive_output(raw)
    assert "AKIAIOSFODNN7EXAMPLE" not in red and "ghp_1234567890abcdefghijKL" not in red and "eyJhbGciOiJIUzI1NiJ9" not in red

    # CloudFox & Kubescape cluster reject missing credentials / cluster context cleanly (HTTP 400)
    with patch("app.api.v1.endpoints.kali.inspect_kali_tool_environment", return_value={"aws": False, "azure": False, "gcp": False}):
        r_cf = client.post("/api/v1/kali/execute", json={"target": "aws", "tool": "cloudfox"})
        assert r_cf.status_code == 400
    with patch("app.api.v1.endpoints.kali.inspect_kali_tool_environment", return_value={"kube_context": ""}):
        r_ks = client.post("/api/v1/kali/execute", json={"target": "cluster", "tool": "kubescape"})
        assert r_ks.status_code == 400

    # SSRFmap rejects bare URL without request file & param even when authorized check passes
    with patch("app.api.v1.endpoints.kali.check_target_authorization", return_value=MagicMock(is_authorized=True, asset_id="a1", status="APPROVED")), \
         patch("app.api.v1.endpoints.kali.validate_target_ssrf_safety"):
        r_ssrf_bad = client.post("/api/v1/kali/execute", json={"target": "/tmp/req.txt", "tool": "ssrfmap"})
        assert r_ssrf_bad.status_code == 400

    # Enriched /kali/tools exposes id, version, default_args, deep_args, input_type for Tools #78-#90
    tools_cat = client.get("/api/v1/kali/tools").json()
    flat = {t["name"]: t for items in tools_cat.values() for t in items}
    assert flat["wapiti"]["id"] == 78 and flat["kubescape"]["id"] == 90
    assert "default_args" in flat["sslyze"] and "deep_args" in flat["sslyze"] and "--regular" not in flat["sslyze"]["default_args"]


def test_amass_active_wordlist_command_auth_and_parser(client):
    """Verify Amass v5.1.1 active command uses Assetnote DNS wordlist, avoids unsupported -src/-ip on enum, enforces auth, and parses IPs conservatively."""
    from app.kali_bridge import build_kali_command_spec

    spec = build_kali_command_spec("amass", "https://example.org/", profile="default")
    assert spec["shell"] is False
    cmd_disp = str(spec["command_display"])
    assert "amass enum" in cmd_disp
    assert "-active" in cmd_disp and "-brute" in cmd_disp and "-passive" not in cmd_disp
    assert "/usr/share/wordlists/dns/assetnote-dns.txt" in cmd_disp
    assert "-min-for-recursive" in cmd_disp and "-max-depth" in cmd_disp
    assert "amass subs" in cmd_disp and "-show -ip" in cmd_disp
    assert "amass-post" in cmd_disp
    assert "/tmp/amass_out.txt" in spec["report_paths"]
    assert "/tmp/amass_enum.log" in spec["report_paths"]
    # Unsupported v5.1.1 enum flags must not appear inside amass enum args
    assert " -src " not in cmd_disp and " -o " not in cmd_disp.split("amass subs")[0]
    # Pre-filled default flags submitted via UI must not duplicate flags
    spec_prefilled = build_kali_command_spec(
        "amass",
        "https://example.org/",
        extra_args="-active -brute -w /usr/share/wordlists/dns/assetnote-dns.txt -min-for-recursive 2 -max-depth 3 -nocolor -timeout 15 -log amass_enum.log",
        profile="default",
    )
    assert str(spec_prefilled["command_display"]).count("-active") == 1

    # Unauthorized target must be rejected cleanly with HTTP 403
    r_unauth = client.post("/api/v1/kali/execute", json={"target": "unapproved-amass-target.example.com", "tool": "amass"})
    assert r_unauth.status_code == 403

    # Authorized apex domain without apex A/AAAA record (e.g. gov.pk) must proceed past DNS check for amass,
    # whereas SecurityRestrictionError (e.g. localhost/cloud metadata) stays strictly blocked (HTTP 403).
    from unittest.mock import MagicMock
    from app.core.exceptions import SecurityRestrictionError, TargetValidationError
    with patch("app.api.v1.endpoints.kali.check_target_authorization", return_value=MagicMock(is_authorized=True, asset_id="a-govpk", status="APPROVED")), \
         patch("app.api.v1.endpoints.kali.validate_target_ssrf_safety", side_effect=TargetValidationError("DNS resolution failed for target host 'gov.pk': getaddrinfo failed.")), \
         patch("app.api.v1.endpoints.kali.run_tool_on_kali", return_value={"output": "", "stderr": "", "returncode": 0, "elapsed_seconds": 0.1, "tool_available": True}) as mock_run:
        r_apex = client.post("/api/v1/kali/execute", json={"target": "https://gov.pk/", "tool": "amass"})
        assert r_apex.status_code == 200 and mock_run.called
    with patch("app.api.v1.endpoints.kali.check_target_authorization", return_value=MagicMock(is_authorized=True, asset_id="a-local", status="APPROVED")), \
         patch("app.api.v1.endpoints.kali.validate_target_ssrf_safety", side_effect=SecurityRestrictionError("Target hostname 'localhost' is a prohibited loopback reference.")):
        r_ssrf = client.post("/api/v1/kali/execute", json={"target": "http://localhost/", "tool": "amass"})
        assert r_ssrf.status_code == 403

    # Parser captures deduplicated hostnames + IPs + ASNs and marks HTTP reachability unverified (INFORMATIONAL)
    sample_out = (
        "example.org 93.184.216.34\n"
        "[Brute] api.example.org 93.184.216.35\n"
        "[Brute] api.example.org 93.184.216.35\n"
        "ASN: 15133 - EDGECAST\n"
    )
    parsed = parse_tool_output("amass", sample_out, "example.org", "exec-amass-1")
    assert len(parsed) == 1
    assert parsed[0].initial_confidence == "INFORMATIONAL"
    assert parsed[0].severity == "INFO"
    assert parsed[0].evidence["http_live_verified"] is False
    assert parsed[0].evidence["discovered_hostnames"] == ["api.example.org", "example.org"]
    recs = {r["hostname"]: r for r in parsed[0].evidence["records"]}
    assert recs["api.example.org"]["ips"] == ["93.184.216.35"]
    assert recs["api.example.org"]["sources"] == ["Brute"]


def test_subfinder_unlimited_100k_output_and_parser(client):
    """Verify Subfinder parses and returns 100,000+ subdomains without 2,000/3,000 line caps."""
    from unittest.mock import MagicMock

    big_subs = "\n".join(f"sub-{i}.example.org" for i in range(120_000))
    parsed = parse_tool_output("subfinder", big_subs, "https://example.org", "exec-sub-120k")
    assert len(parsed) == 1
    assert parsed[0].technical_issue_type == "SUBFINDER_SUBDOMAIN_ENUMERATION"
    assert parsed[0].evidence["total_subdomains"] == 120_000
    assert parsed[0].evidence["http_live_verified"] is False

    # Verify async Kali job polling hydrates complete output from report/log above 2000 lines
    def fake_get(url, **kwargs):
        resp = MagicMock()
        resp.status_code = 200
        resp.raise_for_status = lambda: None
        if "/output" in url:
            assert "lines=1000000" in url
            resp.json.return_value = {"stdout": [f"sub-{i}.example.org" for i in range(2000)], "stderr": []}
        else:
            resp.json.return_value = {
                "status": "succeeded",
                "return_code": 0,
                "output_truncated": True,
                "output_path": "/app/tmp/jobs/job-120k.log",
            }
        return resp

    post_resp = MagicMock()
    post_resp.status_code = 200
    post_resp.raise_for_status = lambda: None
    post_resp.json.return_value = {"job_id": "job-120k"}

    with patch("app.api.v1.endpoints.kali.requests.post", return_value=post_resp), \
         patch("app.api.v1.endpoints.kali.requests.get", side_effect=fake_get), \
         patch("app.api.v1.endpoints.kali.read_full_kali_job_log", return_value=big_subs), \
         patch("app.api.v1.endpoints.kali.collect_report_payload_on_kali", return_value=big_subs), \
         patch("app.api.v1.endpoints.kali.list_kali_output_files", return_value=[]):
        start_r = client.post(
            "/api/v1/kali/execute-async",
            json={"tool": "subfinder", "target": "example.org", "extra_args": "-all -silent -o /tmp/subfinder_out.txt"},
        )
        assert start_r.status_code == 200
        poll_r = client.get("/api/v1/kali/jobs/job-120k")
        assert poll_r.status_code == 200
        body = poll_r.json()
        assert len(body["output"].splitlines()) == 120_000
        assert body["findings_preview"][0]["title"] == "Subfinder Discovered 120,000 Subdomain(s)"


def test_testssl_clean_title_cves_remediation_and_unique_owasp_justifications():
    """Verify testssl excludes 'not vulnerable', puts CVEs/checks in evidence, populates remediation, and produces distinct OWASP 2003-2025 justifications."""
    from app.services.owasp_v2.owasp_mapper import classify_verified_finding

    sample = (
        " Heartbleed (CVE-2014-0160)                not vulnerable (OK)\n"
        " CCS (CVE-2014-0224)                       VULNERABLE (NOT ok)\n"
        " POODLE, SSL (CVE-2014-3566)               VULNERABLE (NOT ok)\n"
        " SWEET32 (CVE-2016-2183, CVE-2016-6329)    not vulnerable (OK)\n"
    )
    parsed = parse_tool_output("testssl.sh", sample, "https://example.org", "exec-tls-1")
    assert len(parsed) == 1
    f = parsed[0]
    assert f.title == "TLS/SSL Cryptographic Vulnerabilities"
    assert "HEARTBLEED" not in f.title and "CCS" not in f.title
    assert f.evidence["vulnerabilities"] == ["CCS", "POODLE"]
    assert "CVE-2014-0224" in f.cve_ids and "CVE-2014-3566" in f.cve_ids
    assert "CVE-2014-0160" not in f.cve_ids
    assert "TLS 1.2" in f.remediation

    cls = classify_verified_finding(
        technical_issue_type=f.technical_issue_type,
        issue_category=f.issue_category,
        title=f.title,
        description=f.description,
        contributing_tools=["testssl.sh"],
    )
    justs = [em.justification for em in cls.edition_mappings]
    assert len(justs) >= 5 and len(set(justs)) == len(justs)


def test_granular_16_web_tls_js_cookie_disclosure_extractors():
    """Verify all 16 requested parameter extractors fire on genuine tool output and avoid false positives on clean output."""
    testssl_out = (
        " TLS 1      offered (deprecated)\n"
        " TLS 1.2    offered (OK)\n"
        " SWEET32 (CVE-2016-2183)                   VULNERABLE (NOT ok)\n"
        " Weak ciphers: TLS_RSA_WITH_RC4_128_SHA    offered\n"
        " Certificate Validity (UTC)                expires in 12 days\n"
        " Strict Transport Security (HSTS)          not offered\n"
    )
    tls_findings = parse_tool_output("testssl.sh", testssl_out, "https://example.org", "exec-tls-16")
    tls_types = {f.technical_issue_type for f in tls_findings}
    assert {
        "INSECURE_TLS_1_0",
        "TLS_SWEET32_ATTACK",
        "TLS_WEAK_CIPHER_SUITES",
        "SSL_CERTIFICATE_EXPIRING_SOON",
        "MISSING_HSTS_HEADER",
    }.issubset(tls_types)

    nikto_out = (
        "- Nikto v2.5.0 (sullo@cirt.net)\n"
        "+ Target IP: 93.184.216.34\n"
        "+ The anti-clickjacking X-Frame-Options header is not present.\n"
        "+ Strict-Transport-Security HTTP header is not set.\n"
        "+ Content-Security-Policy header is not set.\n"
        "+ Permissions-Policy header is not set.\n"
        "+ Cookie sessionid created without the httponly flag.\n"
        "+ Cookie sessionid created without the secure flag.\n"
        "+ OSVDB-3092: /debug: Internal IP 10.24.18.9 leaked in X-Backend-Server header.\n"
        "+ Host header attack: X-Forwarded-Host reflected in password reset redirect.\n"
        "+ Contact email found on /about: support@example.org\n"
    )
    nikto_findings = parse_tool_output("nikto", nikto_out, "https://example.org", "exec-nikto-16")
    nikto_types = {f.technical_issue_type for f in nikto_findings}
    assert {
        "MISSING_SECURITY_HEADERS",
        "MISSING_HSTS_HEADER",
        "MISSING_CSP_HEADER",
        "MISSING_PERMISSIONS_POLICY_HEADER",
        "COOKIE_MISSING_HTTPONLY",
        "COOKIE_MISSING_SECURE",
        "INTERNAL_IP_ADDRESS_DISCLOSURE",
        "HOST_HEADER_INJECTION",
        "EMAIL_ADDRESS_DISCLOSURE",
    }.issubset(nikto_types)
    email_f = next(f for f in nikto_findings if f.technical_issue_type == "EMAIL_ADDRESS_DISCLOSURE")
    assert "support@example.org" in email_f.evidence["disclosed_emails"]
    assert "sullo@cirt.net" not in email_f.evidence["disclosed_emails"]

    whatweb_out = '{"target":"https://example.org","plugins":{"jQuery":{"version":["3.3.1"]},"Bootstrap":{"version":["4.1.3"]}}}\n'
    ww_findings = parse_tool_output("whatweb", whatweb_out, "https://example.org", "exec-ww-16")
    ww_types = {f.technical_issue_type for f in ww_findings}
    assert {
        "JQUERY_XSS_OPTION_INJECTION",
        "JQUERY_XSS_OPTIONS_MANIPULATION",
        "JQUERY_PROTOTYPE_POLLUTION",
        "VULNERABLE_JAVASCRIPT_LIBRARIES",
    }.issubset(ww_types)

    # Negative check: clean TLS 1.2 + jQuery 3.6.0 + no missing headers should produce zero false positives
    clean_testssl = (
        " TLS 1      not offered\n"
        " TLS 1.2    offered (OK)\n"
        " SWEET32    not vulnerable (OK)\n"
        " RC4        not offered (OK)\n"
    )
    assert parse_tool_output("testssl.sh", clean_testssl, "https://example.org", "exec-clean-1") == []

    clean_ww = '{"target":"https://example.org","plugins":{"jQuery":{"version":["3.7.1"]}}}\n'
    clean_ww_types = {f.technical_issue_type for f in parse_tool_output("whatweb", clean_ww, "https://example.org", "exec-clean-2")}
    assert clean_ww_types == {"WEB_TECHNOLOGY_FINGERPRINT"}


def test_batch2_bootstrap_prettyphoto_tls11_mixed_sri_csp_proxy_extractors():
    """Verify Batch 2 extractors fire on genuine output and stay quiet on clean output."""
    testssl_out = (
        " TLS 1.1    offered (deprecated)\n"
        " TLS 1.2    offered (OK)\n"
        " Strict-Transport-Security: max-age=3600 (too short)\n"
    )
    tls_types = {f.technical_issue_type for f in parse_tool_output("testssl.sh", testssl_out, "https://example.org", "exec-b2-tls")}
    assert {"INSECURE_TLS_1_1", "HSTS_WEAK_CONFIGURATION"}.issubset(tls_types)

    whatweb_out = (
        '{"target":"https://example.org","plugins":{'
        '"Bootstrap":{"version":["3.3.7"]},'
        '"jQuery":{"version":["2.2.4"]},'
        '"prettyPhoto":{"version":["3.1.5"]}'
        '}}\n'
    )
    ww_types = {f.technical_issue_type for f in parse_tool_output("whatweb", whatweb_out, "https://example.org", "exec-b2-ww")}
    assert {
        "BOOTSTRAP_XSS_VULNERABILITY",
        "JQUERY_XSS_CROSS_DOMAIN_AJAX",
        "JQUERY_PRETTYPHOTO_XSS",
        "OUTDATED_JAVASCRIPT_LIBRARIES",
    }.issubset(ww_types)

    nikto_out = (
        "+ Active mixed content over HTTPS: <script src=\"http://cdn.example.net/app.js\"></script>\n"
        "+ Insecure frame (external): iframe without sandbox attribute\n"
        "+ Insecure transition from HTTPS to HTTP in form post: <form action=\"http://example.org/login\">\n"
        "+ Internal path disclosure: /var/www/html/app/config.php\n"
        "+ Content-Security-Policy: script-src 'self'\n"
        "+ Content-Security-Policy: img-src *\n"
        "+ CF-RAY: 8a1b2c3d4e5f-BOM (Reverse Proxy)\n"
        "+ External script loaded without Subresource Integrity (SRI): <script src=\"https://cdn.jsdelivr.net/npm/app.js\"></script>\n"
    )
    nikto_types = {f.technical_issue_type for f in parse_tool_output("nikto", nikto_out, "https://example.org", "exec-b2-nikto")}
    assert {
        "ACTIVE_MIXED_CONTENT_HTTPS",
        "INSECURE_EXTERNAL_IFRAME",
        "INSECURE_HTTPS_TO_HTTP_FORM_POST",
        "INTERNAL_UNIX_PATH_DISCLOSURE",
        "CSP_MISSING_OBJECT_SRC",
        "MULTIPLE_CSP_HEADERS",
        "REVERSE_PROXY_DETECTED",
        "MISSING_SUBRESOURCE_INTEGRITY",
    }.issubset(nikto_types)


def test_batch3_lodash_xss_hpp_cookie_secure_error_csp_directives():
    """Verify Batch 3 extractors (Lodash CVEs, XSS variants, HPP, Secure cookie, Content-Type, errors, CSP quality)."""
    whatweb_out = '{"target":"https://example.org","plugins":{"Lodash":{"version":["4.17.4"]}}}\n'
    ww_types = {f.technical_issue_type for f in parse_tool_output("whatweb", whatweb_out, "https://example.org", "exec-b3-ww")}
    assert {
        "LODASH_COMMAND_INJECTION_TEMPLATE",
        "LODASH_REDOS_TRIM",
        "LODASH_PROTOTYPE_POLLUTION_ZIPOBJECTDEEP",
        "LODASH_PROTOTYPE_POLLUTION_DEFAULTSDEEP",
        "LODASH_REDOS_DATE_HANDLER",
        "LODASH_PROTOTYPE_POLLUTION_MERGE",
        "LODASH_MAID_PROTOTYPE_POLLUTION",
    }.issubset(ww_types)

    nikto_out = (
        "+ Cross-site Scripting (requiring unencoded quote): URL encoded GET input cd was set to MwAxADcA\"onmouseover=uBuX(96602)\"\n"
        "+ HTTP Parameter Pollution: query parameter override detected\n"
        "+ Cookie sessionid created without the secure flag.\n"
        "+ Cookie prefs has SameSite=None without Secure flag.\n"
        "+ Content-Type header is not set on /api/raw.\n"
        "+ Fatal error: Uncaught Exception in /var/www/app/index.php on line 42\n"
        "+ Content-Security-Policy: default-src 'self' http://cdn.example.com https: data: 'unsafe-inline'\n"
    )
    nikto_types = {f.technical_issue_type for f in parse_tool_output("nikto", nikto_out, "https://example.org", "exec-b3-nikto")}
    assert {
        "XSS_REQUIRING_UNENCODED_QUOTE",
        "HTTP_PARAMETER_POLLUTION",
        "COOKIE_MISSING_SECURE",
        "COOKIE_INCONSISTENT_PROPERTIES",
        "MISSING_CONTENT_TYPE_HEADER",
        "PROGRAMMING_ERROR_MESSAGES",
        "CSP_UNSAFE_DIRECTIVE",
        "CSP_DATA_URI_USED",
        "CSP_DEFAULT_SRC_USED",
        "CSP_INSECURE_PROTOCOL",
        "CSP_SCHEME_URI_DETECTED",
    }.issubset(nikto_types)
