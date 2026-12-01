"""OWASP Sentinel - Kali Pentester API Endpoint."""

from __future__ import annotations

import logging
import shlex
import time
import uuid
from datetime import datetime, timezone
from typing import Literal, Optional

import requests
from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.core.exceptions import SentinelException, TargetValidationError
from app.models.db.asset import AuthorizedAsset
from app.models.db.scan import ScanJob
from app.services.asset_service import check_target_authorization
from app.services.audit_service import record_audit_event
from app.services.owasp_v2.applicability import parse_target
from app.services.owasp_v2.finding_persistence import persist_verified_findings_for_scan
from app.services.owasp_v2.finding_verifier import verify_and_deduplicate
from app.services.owasp_v2.owasp_mapper import classify_verified_finding
from app.services.owasp_v2.result_parser import parse_tool_output
from app.services.owasp_v2.tool_registry import TOOL_REGISTRY
from app.services.path_finder_service import validate_target_ssrf_safety

from app.kali_bridge import (
    ADVANCED_TOOL_PROFILES,
    build_kali_command,
    build_kali_command_spec,
    check_catalog_tools_on_kali,
    check_kali_health,
    collect_report_payload_on_kali,
    extract_output_roots_from_execution,
    get_kali_api_url,
    get_kali_mcp_logs_and_processes,
    inspect_kali_tool_environment,
    list_kali_output_files,
    read_full_kali_job_log,
    read_kali_output_file,
    redact_sensitive_output,
    run_tool_on_kali,
    verify_all_kali_tools,
)

logger = logging.getLogger("sentinel.kali")
router = APIRouter()
_ASYNC_JOB_META: dict[str, dict[str, object]] = {}


class KaliScanRequest(BaseModel):
    target: str = Field(..., description="Target URL, IP, path, container ref, or cloud provider")
    tool: str = Field(..., description="Name of the Kali tool to execute")
    extra_args: str = Field("", description="Additional or custom CLI flags")
    profile: Literal["default", "deep", "custom"] = Field("default", description="Command profile")
    auth_header: str = Field("", description="Optional authentication header (e.g. Authorization: Bearer ...)")
    cookie: str = Field("", description="Optional session cookie string")
    ssrf_param: str = Field("", description="Target SSRF parameter name for SSRFmap")
    kube_context: str = Field("", description="Explicit Kubernetes context for cluster scan")
    cloud_profile: str = Field("", description="Explicit AWS/cloud profile name")


class KaliVerifyAllRequest(BaseModel):
    flag: str = Field("-h", description="CLI flag (e.g. -h) to verify all cataloged tools")


class KaliOutputFileItem(BaseModel):
    path: str
    name: str
    size: int
    ext: str = ""
    modified: float = 0.0


class KaliScanResult(BaseModel):
    target: str
    tool_executed: str
    command_ran: str
    output: str
    stderr: str
    returncode: int
    elapsed_seconds: float
    timestamp: str
    tool_available: bool
    findings_saved: int = 0
    output_files: list[KaliOutputFileItem] = Field(default_factory=list)
    tool_id: Optional[int] = None
    tool_version: str = ""
    profile: str = "default"
    start_time: str = ""
    end_time: str = ""
    execution_status: str = "COMPLETED"
    findings_preview: list[dict[str, object]] = Field(default_factory=list)


TOOL_CATALOG: dict[str, list[dict[str, str]]] = {
    "Network Reconnaissance & Scanning": [
        {"name": "nmap", "description": "Network mapper & service scanner", "example_args": "-p- -sV -sC -A -T4 -Pn --script vuln"},
        {"name": "rustscan", "description": "Ultra-fast port scanner", "example_args": "--ulimit 5000 -- -sV -sC -A"},
        {"name": "masscan", "description": "High-speed internet-scale port scanner", "example_args": "-p1-65535 --rate 10000 -oJ /tmp/masscan_out.json"},
        {"name": "autorecon", "description": "Comprehensive automated recon", "example_args": '--nmap-append="-p- -sV -sC -A"'},
        {"name": "amass", "description": "Active subdomain enumeration with Assetnote DNS wordlist", "example_args": "-active -brute -w /usr/share/wordlists/dns/assetnote-dns.txt -min-for-recursive 2 -max-depth 3 -nocolor -timeout 15 -log amass_enum.log"},
        {"name": "subfinder", "description": "Fast passive subdomain discovery", "example_args": "-all -silent -o /tmp/subfinder_out.txt"},
        {"name": "fierce", "description": "DNS reconnaissance", "example_args": "--wide"},
        {"name": "dnsenum", "description": "DNS information gathering", "example_args": "-f /usr/share/wordlists/dnsmap.txt --threads 10"},
        {"name": "dnsrecon", "description": "DNS enumeration & zone transfer", "example_args": "-t std,brt,axfr -D /usr/share/wordlists/dnsmap.txt"},
        {"name": "theharvester", "description": "Email and subdomain harvesting", "example_args": "-b all -l 500 -f /tmp/theharvester_out.html"},
        {"name": "responder", "description": "LLMNR, NBT-NS and MDNS poisoner", "example_args": "-I eth0 -wdv"},
        {"name": "enum4linux-ng", "description": "Advanced SMB enumeration", "example_args": "-A -oJ /tmp/enum4linux_out"},
        {"name": "whois", "description": "Domain & IP WHOIS ownership lookup", "example_args": ""},
        {"name": "showmount", "description": "NFS mount & share enumeration", "example_args": "-e"},
    ],
    "Web Application Security": [
        {"name": "gobuster", "description": "Directory/file brute-forcer", "example_args": "-w /usr/share/seclists/Discovery/Web-Content/raft-large-directories.txt -x php,html,js -t 50 -k"},
        {"name": "feroxbuster", "description": "Recursive content discovery", "example_args": "-w /usr/share/seclists/Discovery/Web-Content/raft-large-directories.txt -x php,html,txt,js,json -t 50 -d 4 -k --smart"},
        {"name": "ffuf", "description": "Fast web fuzzer", "example_args": "-w /usr/share/seclists/Discovery/Web-Content/raft-large-directories.txt -mc 200,204,301,302,307,401,403 -t 50 -recursion -recursion-depth 2"},
        {"name": "dirsearch", "description": "Advanced directory discovery", "example_args": "-e '*' -r -R 4 -t 50 --crawl --random-agent"},
        {"name": "nuclei", "description": "Template-based vulnerability scanner", "example_args": "-severity critical,high,medium -stats -rl 100 -c 50"},
        {"name": "nikto", "description": "Web server vulnerability scanner", "example_args": "-C all -Tuning 1234567890bde"},
        {"name": "sqlmap", "description": "Automated SQL injection tool", "example_args": "--batch --level=5 --risk=3 --dbs --threads=10 --random-agent"},
        {"name": "wpscan", "description": "WordPress security scanner", "example_args": "--enumerate vp,vt,u,dbe --plugins-detection aggressive --random-user-agent"},
        {"name": "dalfox", "description": "Advanced XSS vulnerability scanner", "example_args": "--deep-domxss --mining-dom"},
        {"name": "commix", "description": "Command injection vulnerability scanner", "example_args": "--batch --level=3 --crawl=2"},
        {"name": "nosqlmap", "description": "Automated NoSQL injection & database exploitation", "example_args": "--attack 2 --httpMethod GET --injectSize 6"},
        {"name": "jaeles", "description": "Signature-based web vulnerability scanner", "example_args": "-s /root/.jaeles/base-signatures/common -c 20"},
        {"name": "whatweb", "description": "Web technology fingerprinter", "example_args": "-a 3 --log-verbose=/tmp/whatweb_out.txt"},
        {"name": "wafw00f", "description": "WAF detector", "example_args": "-a -v"},
        {"name": "arjun", "description": "HTTP parameter discovery", "example_args": "-m GET,POST,JSON --stable"},
        {"name": "httpx", "description": "Fast HTTP probing & tech detection", "example_args": "-tech-detect -status-code -title -web-server -cdn -vhost"},
        {"name": "katana", "description": "Next-generation crawling", "example_args": "-jc -kf all -d 5 -ef woff,css,png,svg,jpg,woff2,jpeg,gif -jsonl -o /tmp/katana_out.jsonl"},
        {"name": "gospider", "description": "Fast web spidering & link discovery", "example_args": "-d 5 -t 20 -c 10 --js --sitemap --robots -o /tmp/gospider_out"},
        {"name": "testssl.sh", "description": "SSL/TLS cipher, protocol & vulnerability auditor", "example_args": "--full --vulnerable --headers"},
        {"name": "jwt-tool", "description": "JSON Web Token testing", "example_args": "-M at"},
        {"name": "zap-cli", "description": "OWASP ZAP automated quick scan", "example_args": ""},
        {"name": "xsrfprobe", "display_name": "XSRFProbe", "description": "CSRF/XSRF Security Assessment", "example_args": "--crawl --max-urls 200 --max-depth 5 --crawl-timeout 600 --delay 1 --json -vv -o /tmp/xsrfprobe_out"},
        {"name": "wapiti", "display_name": "Wapiti", "description": "Black-box web application vulnerability scanner", "example_args": "--flush-session --no-bugreport -d 2 -f json -o /tmp/wapiti_out.json"},
        {"name": "sslyze", "display_name": "SSLyze", "description": "TLS/SSL cipher, protocol, Heartbleed & certificate analyzer", "example_args": "--json_out=- --quiet"},
        {"name": "ssrfmap", "display_name": "SSRFmap", "description": "Automatic SSRF assessment from HTTP request files", "example_args": "-m readfiles -p url"},
    ],
    "API & GraphQL Security": [
        {"name": "kiterunner", "display_name": "Kiterunner", "description": "Contextual API endpoint and hidden route discovery (kr)", "example_args": "-w /usr/share/seclists/Discovery/Web-Content/api/api-endpoints.txt -d 0 -x 10 -o json -q"},
        {"name": "inql", "display_name": "InQL", "description": "GraphQL schema introspection and query analysis", "example_args": "--no-generate-html --no-generate-queries -o /tmp/inql_out"},
        {"name": "graphql-cop", "display_name": "GraphQL Cop", "description": "GraphQL security misconfiguration & DoS auditor", "example_args": "-o json"},
        {"name": "schemathesis", "display_name": "Schemathesis", "description": "Property-based OpenAPI & GraphQL vulnerability tester", "example_args": "--checks all --rate-limit 60/m"},
    ],
    "Source Code & Dependency Security": [
        {"name": "semgrep", "display_name": "Semgrep", "description": "Multi-language SAST static code analysis", "example_args": "--config auto --json --quiet"},
        {"name": "gitleaks", "display_name": "Gitleaks", "description": "Redacted secret & credential detection in code/git", "example_args": "--no-git --redact=100 -f json -r -"},
        {"name": "grype", "display_name": "Grype", "description": "Container image, SBOM & filesystem CVE scanner", "example_args": "-o json -q"},
        {"name": "osv-scanner", "display_name": "OSV-Scanner", "description": "Lockfile & dependency SCA vulnerability scanner", "example_args": "-r -f json"},
    ],
    "Authentication & Password Security": [
        {"name": "hydra", "description": "Network login cracker", "example_args": "-L /usr/share/wordlists/metasploit/unix_users.txt -P /usr/share/wordlists/rockyou.txt -t 4 -f ssh"},
        {"name": "john", "description": "John the Ripper password cracker", "example_args": "--wordlist=/usr/share/wordlists/rockyou.txt --rules=jumbo"},
        {"name": "hashcat", "description": "GPU-accelerated password recovery", "example_args": "-m 0 -a 0 /usr/share/wordlists/rockyou.txt -O -w 4"},
        {"name": "medusa", "description": "Parallel login brute-forcer", "example_args": "-U /usr/share/wordlists/metasploit/unix_users.txt -P /usr/share/wordlists/rockyou.txt -M ssh -t 4 -f"},
        {"name": "patator", "description": "Multi-purpose brute-forcer", "example_args": "ssh_login user=FILE0 password=FILE1 0=/usr/share/wordlists/metasploit/unix_users.txt 1=/usr/share/wordlists/rockyou.txt -x ignore:mesg='Authentication failed.'"},
        {"name": "crackmapexec", "description": "Network service enumeration (NetExec)", "example_args": "smb --shares --users --pass-pol"},
        {"name": "smbmap", "description": "SMB share enumeration", "example_args": "-u '' -p '' -r"},
        {"name": "evil-winrm", "description": "Windows Remote Management shell", "example_args": ""},
        {"name": "hash-identifier", "description": "Hash type identification", "example_args": ""},
    ],
    "Binary Analysis & Reverse Engineering": [
        {"name": "gdb", "description": "GNU Debugger", "example_args": '-q -batch -ex "set disassembly-flavor intel" -ex "disassemble main"'},
        {"name": "radare2", "description": "Advanced reverse engineering framework", "example_args": '-A -q -c "aaa; afl; pdf @ main; izz"'},
        {"name": "ghidra", "description": "NSA reverse engineering suite (headless)", "example_args": ""},
        {"name": "binwalk", "description": "Firmware analysis and extraction", "example_args": "-e -M -A"},
        {"name": "checksec", "description": "Binary security property checker", "example_args": ""},
        {"name": "strings", "description": "Extract printable strings", "example_args": "-a -n 8"},
        {"name": "objdump", "description": "Display object file information", "example_args": "-d -M intel"},
        {"name": "ROPgadget", "description": "ROP/JOP gadget finder", "example_args": "--depth 10 --all"},
        {"name": "pwntools", "description": "CTF framework and exploit library", "example_args": ""},
    ],
    "Cloud & Container Security": [
        {"name": "prowler", "description": "AWS/Azure/GCP security assessment", "example_args": "aws -M csv json-ocsf -S -F prowler_out"},
        {"name": "scout-suite", "description": "Multi-cloud security auditing", "example_args": "aws --report-dir /tmp/scout_out --quiet"},
        {"name": "trivy", "description": "Container/repo/fs vulnerability scanner", "example_args": "--severity HIGH,CRITICAL --format json -o /tmp/trivy_out.json"},
        {"name": "kube-hunter", "description": "Kubernetes penetration testing", "example_args": "--active"},
        {"name": "kube-bench", "description": "CIS Kubernetes benchmark checker", "example_args": "run --targets master,node --json"},
        {"name": "docker-bench-security", "description": "Docker security assessment", "example_args": "-l /tmp/docker_bench.log -c container_images"},
        {"name": "checkov", "description": "Infrastructure as code security", "example_args": "--output json --output-file-path /tmp/checkov_out"},
        {"name": "cloudfox", "display_name": "CloudFox", "description": "Cloud situational awareness & attack path auditing", "example_args": "aws all-checks"},
        {"name": "kubescape", "display_name": "Kubescape", "description": "Kubernetes cluster, manifest, Helm & image security scanner", "example_args": "-f json"},
    ],
    "CTF & Forensics": [
        {"name": "volatility", "description": "Memory forensics framework (Volatility 3)", "example_args": "windows.info"},
        {"name": "foremost", "description": "File carving and data recovery", "example_args": "-T -v -o /tmp/foremost_out"},
        {"name": "steghide", "description": "Steganography detection and extraction", "example_args": 'extract -p "" -f'},
        {"name": "exiftool", "description": "Metadata reader", "example_args": "-a -u -g1 -s"},
        {"name": "autopsy", "description": "Digital forensics platform", "example_args": ""},
        {"name": "sleuthkit", "description": "Digital forensics tools (fls)", "example_args": "-r -p"},
    ],
    "Bug Bounty & OSINT Arsenal": [
        {"name": "sherlock", "description": "Username investigation across social networks", "example_args": "--print-found --csv"},
        {"name": "spiderfoot", "description": "OSINT automation scan", "example_args": "-t DOMAIN_NAME,IP_ADDRESS -m all -o csv -q"},
        {"name": "shodan", "description": "Internet-connected device search", "example_args": "host"},
        {"name": "censys", "description": "Internet asset discovery", "example_args": "view"},
        {"name": "subjack", "description": "Subdomain takeover checker", "example_args": "-w /usr/share/wordlists/seclists/Discovery/DNS/deepmagic.com-prefixes-top500.txt -t 100 -timeout 30 -ssl -v"},
        {"name": "trufflehog", "description": "Git/filesystem secret scanning", "example_args": "--json"},
        {"name": "waybackurls", "description": "Historical URL discovery", "example_args": ""},
        {"name": "gau", "description": "Get All URLs from multiple sources", "example_args": "--threads 5 --subs --blacklist png,jpg,gif,css,woff"},
        {"name": "searchsploit", "description": "Exploit-DB CVE & vulnerability advisory lookup", "example_args": "--id --cve"},
        {"name": "msfconsole", "description": "Metasploit Framework module & CVE advisory search", "example_args": "-q -x"},
    ],
}


@router.get("/tools")
def list_kali_tools():
    """Return the categorized Kali tool catalog enriched with verified profile definitions."""
    enriched: dict[str, list[dict[str, object]]] = {}
    seq_id = 0
    for category, items in TOOL_CATALOG.items():
        cat_list: list[dict[str, object]] = []
        for item in items:
            seq_id += 1
            entry: dict[str, object] = dict(item)
            prof = ADVANCED_TOOL_PROFILES.get(str(item["name"]).lower())
            if prof:
                entry["id"] = prof["id"]
                entry["version"] = prof["version"]
                entry["default_args"] = prof["default_args"]
                entry["deep_args"] = prof["deep_args"]
                entry["example_args"] = prof["default_args"]
                entry["input_type"] = prof["input_type"]
                entry["requires_credentials"] = prof["requires_credentials"]
                entry["requires_special_input"] = prof["requires_special_input"]
            else:
                entry["id"] = seq_id
            cat_list.append(entry)
        enriched[category] = cat_list
    return enriched


@router.get("/status")
def get_kali_bridge_status():
    """Check live connectivity and full per-tool availability on the Kali Docker container."""
    connected, tools_status = check_kali_health()
    if connected:
        all_names = [t["name"] for tools in TOOL_CATALOG.values() for t in tools]
        catalog_status = check_catalog_tools_on_kali(all_names)
        if catalog_status:
            tools_status = {**tools_status, **catalog_status}
    return {
        "connected": connected,
        "kali_api_url": get_kali_api_url(),
        "tools_status": tools_status,
    }


@router.get("/logs")
def get_kali_logs(lines: int = 40):
    """Fetch live processes and background jobs running inside the Kali Docker container."""
    all_names = [t["name"] for tools in TOOL_CATALOG.values() for t in tools]
    return get_kali_mcp_logs_and_processes(lines=lines, known_tools=all_names)


def _persist_single_kali_tool_findings(
    db: Session,
    tool: str,
    target: str,
    extra: str,
    command_ran: str,
    output_text: str,
    stderr_text: str,
    returncode: int,
    elapsed_seconds: float,
) -> int:
    """Parse, verify, classify, and persist real findings from an individual Kali tool execution."""
    if not output_text or any(tok in extra.split() for tok in ("-h", "--help", "--version", "-V", "version", "help")):
        return 0, []

    parsed_info = parse_target(target, allow_intrusive=True)
    host = (parsed_info.hostname or "").strip().lower()
    base_url = (parsed_info.base_url or target).strip()
    exec_id = f"kali-single-{uuid.uuid4()}"

    parsed = parse_tool_output(
        tool_name=tool,
        stdout=output_text,
        target=base_url,
        tool_execution_id=exec_id,
    )
    if not parsed:
        return 0, []

    verified = verify_and_deduplicate(parsed)
    if not verified:
        return 0, []

    preview = [
        {
            "title": vf.title,
            "severity": vf.severity,
            "status": vf.verification_status,
            "issue_category": vf.issue_category,
            "owasp_2025": classify_verified_finding(
                vf.technical_issue_type, vf.issue_category, vf.title, vf.description, vf.contributing_tools
            ).primary_2025_code,
        }
        for vf in verified[:20]
    ]

    # Resolve matching AuthorizedAsset by canonical_url or hostname (including www. variant)
    asset = db.scalars(
        select(AuthorizedAsset).where(AuthorizedAsset.canonical_url == base_url)
    ).first()
    if not asset and not base_url.endswith("/"):
        asset = db.scalars(
            select(AuthorizedAsset).where(AuthorizedAsset.canonical_url == f"{base_url}/")
        ).first()
    if not asset and host:
        alt_host = host.removeprefix("www.") if host.startswith("www.") else f"www.{host}"
        asset = db.scalars(
            select(AuthorizedAsset).where(AuthorizedAsset.host.in_([host, alt_host]))
        ).first()
    if not asset:
        return 0, preview

    now = datetime.now(timezone.utc)
    scan_job = ScanJob(
        target_id=asset.id,
        scope_grant_id=asset.scope_grant_id,
        status="COMPLETED",
        started_at=now,
        completed_at=now,
        total_checks=1,
        passed_checks=1,
        failed_checks=len(verified),
        scan_metadata={
            "pipeline": "kali-pentester-tool",
            "tool": tool,
            "target_input": target,
        },
    )
    db.add(scan_job)
    db.flush()

    tool_record = {
        "execution_id": exec_id,
        "tool_name": tool,
        "category": "Kali Pentester Single Tool",
        "phase_number": 0,
        "phase_name": "KALI_SINGLE_TOOL",
        "command": command_ran,
        "tool_version": "",
        "target_used": target,
        "status": "COMPLETED" if returncode == 0 else "NON_ZERO_EXIT",
        "exit_code": returncode,
        "started_at": now.isoformat(),
        "completed_at": now.isoformat(),
        "duration_seconds": float(elapsed_seconds or 0.0),
        "stdout_length": len(output_text),
        "stdout": output_text[:120_000],
        "stderr": (stderr_text or "")[:30_000],
    }

def _persist_single_kali_tool_findings(
    db: Session,
    tool: str,
    target: str,
    extra: str,
    command_ran: str,
    output_text: str,
    stderr_text: str,
    returncode: int,
    elapsed_seconds: float,
    tool_version: str = "",
    parse_payload: str = "",
) -> tuple[int, list[dict[str, object]]]:
    """Parse, verify, classify, and persist real findings from an individual Kali tool execution."""
    payload_to_parse = parse_payload or output_text
    if not payload_to_parse or any(tok in extra.split() for tok in ("-h", "--help", "--version", "-V", "version", "help")):
        return 0, []

    parsed_info = parse_target(target, allow_intrusive=True)
    host = (parsed_info.hostname or "").strip().lower()
    base_url = (parsed_info.base_url or target).strip()
    exec_id = f"kali-single-{uuid.uuid4()}"

    parsed = parse_tool_output(
        tool_name=tool,
        stdout=payload_to_parse,
        target=base_url,
        tool_execution_id=exec_id,
    )
    if not parsed:
        return 0, []

    verified = verify_and_deduplicate(parsed)
    if not verified:
        return 0, []

    preview = [
        {
            "title": vf.title,
            "severity": vf.severity,
            "status": vf.verification_status,
            "issue_category": vf.issue_category,
            "owasp_2025": classify_verified_finding(
                vf.technical_issue_type, vf.issue_category, vf.title, vf.description, vf.contributing_tools
            ).primary_2025_code,
        }
        for vf in verified[:20]
    ]

    # Resolve matching AuthorizedAsset by canonical_url or hostname (including www. variant)
    asset = db.scalars(
        select(AuthorizedAsset).where(AuthorizedAsset.canonical_url == base_url)
    ).first()
    if not asset and not base_url.endswith("/"):
        asset = db.scalars(
            select(AuthorizedAsset).where(AuthorizedAsset.canonical_url == f"{base_url}/")
        ).first()
    if not asset and host:
        alt_host = host.removeprefix("www.") if host.startswith("www.") else f"www.{host}"
        asset = db.scalars(
            select(AuthorizedAsset).where(AuthorizedAsset.host.in_([host, alt_host]))
        ).first()
    if not asset:
        return 0, preview

    now = datetime.now(timezone.utc)
    scan_job = ScanJob(
        target_id=asset.id,
        scope_grant_id=asset.scope_grant_id,
        status="COMPLETED",
        started_at=now,
        completed_at=now,
        total_checks=1,
        passed_checks=1,
        failed_checks=len(verified),
        scan_metadata={
            "pipeline": "kali-pentester-tool",
            "tool": tool,
            "target_input": target,
        },
    )
    db.add(scan_job)
    db.flush()

    tool_record = {
        "execution_id": exec_id,
        "tool_name": tool,
        "category": "Kali Pentester Single Tool",
        "phase_number": 0,
        "phase_name": "KALI_SINGLE_TOOL",
        "command": command_ran,
        "tool_version": tool_version[:120],
        "target_used": target,
        "status": "COMPLETED" if returncode == 0 else "NON_ZERO_EXIT",
        "exit_code": returncode,
        "started_at": now.isoformat(),
        "completed_at": now.isoformat(),
        "duration_seconds": float(elapsed_seconds or 0.0),
        "stdout_length": len(output_text),
        "stdout": redact_sensitive_output(output_text)[:120_000],
        "stderr": redact_sensitive_output(stderr_text or "")[:30_000],
    }

    persisted, _ = persist_verified_findings_for_scan(
        db=db,
        verified_findings=verified,
        target_id=asset.id,
        scan_job_id=scan_job.id,
        v2_scan_id=None,
        source_label=f"Kali Pentester ({tool})",
        tool_records_override=[tool_record],
    )
    return len(persisted), preview


def _prepare_kali_execution(request: KaliScanRequest, db: Session) -> dict[str, object]:
    """Validate target authorization, special inputs, and build safe command spec."""
    target = request.target.strip()
    tool = request.tool.strip()
    extra = request.extra_args.strip()
    profile = (request.profile or "default").strip().lower()

    if not target:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Target URL, IP, path, container ref, or provider is required.",
        )

    extra_tokens = extra.split()
    info_flags = ("-h", "--help", "--version", "-v", "version", "help", "--list-modules", "-l", "--list-tests")
    is_cli_info_only = any(tok in info_flags for tok in extra_tokens)
    tool_lower = tool.lower()

    # Enforce target authorization & SSRF guard for intrusive/active enumeration tools and active deep scans
    requires_auth_guard = tool_lower in ("xsrfprobe", "ssrfmap", "amass") or (
        profile == "deep" and tool_lower in ("wapiti", "schemathesis", "graphql-cop")
    )
    if requires_auth_guard and not is_cli_info_only:
        req_target = target
        if tool_lower == "ssrfmap" and target.startswith("/tmp/"):
            # Extract target Host/URL from authorized raw HTTP request file inside sentinel_kali:/tmp/
            try:
                fobj = read_kali_output_file(target, max_bytes=32768)
                for ln in (fobj.get("text") or "").splitlines():
                    if ln.lower().startswith("host:"):
                        req_target = f"https://{ln.split(':', 1)[1].strip()}"
                        break
            except Exception:
                pass
        if not (tool_lower == "ssrfmap" and target.startswith("/") and req_target == target):
            clearance = check_target_authorization(db=db, target=req_target)
            if not clearance.is_authorized or not clearance.asset_id:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail={
                        "error": "Unauthorized Target",
                        "code": clearance.status,
                        "message": (
                            f"{tool} requires an explicitly authorized target and active scope before "
                            f"testing endpoints. {clearance.reason}"
                        ),
                    },
                )
            asset = db.get(AuthorizedAsset, clearance.asset_id)
            scope = asset.scope_grant if asset else None
            try:
                validate_target_ssrf_safety(
                    req_target,
                    allow_private=bool((scope and scope.allow_private_ips) or (asset and asset.is_private_ip)),
                )
            except TargetValidationError as exc:
                # Apex domains targeted for subdomain discovery (e.g. gov.pk) often lack an A/AAAA record at the root;
                # validate_target_ssrf_safety has already checked IP literals, localhost, and cloud metadata endpoints.
                parsed_host = (parse_target(req_target).hostname or "").strip().lower()
                if not (
                    tool_lower == "amass"
                    and "." in parsed_host
                    and not parsed_host.endswith((".local", ".internal", ".localhost"))
                ):
                    raise HTTPException(
                        status_code=status.HTTP_403_FORBIDDEN,
                        detail={"error": "SSRF Protection Blocked", "code": exc.code, "message": exc.message},
                    ) from exc
            except SentinelException as exc:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail={"error": "SSRF Protection Blocked", "code": exc.code, "message": exc.message},
                ) from exc

    gitleaks_is_git = False
    resolved_kube_ctx = request.kube_context.strip()

    if not is_cli_info_only:
        # Validate special inputs per tool
        if tool_lower == "ssrfmap":
            has_req_file = target.startswith(("/", "./")) or "-r" in extra_tokens
            has_param = bool(request.ssrf_param.strip()) or "-p" in extra_tokens
            if not has_req_file or not has_param:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="SSRFmap requires a raw HTTP request file path (e.g. /tmp/request.txt or -r <file>) and candidate parameter (-p <param>).",
                )
        elif tool_lower == "gitleaks" and target.startswith(("/", "./")):
            env_info = inspect_kali_tool_environment("gitleaks", target)
            gitleaks_is_git = bool(env_info.get("is_git"))
        elif tool_lower == "cloudfox":
            env_info = inspect_kali_tool_environment("cloudfox", target)
            prov = target.lower() if target.lower() in ("aws", "azure", "gcp") else "aws"
            if not env_info.get(prov):
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"CloudFox '{prov}' requires configured cloud CLI credentials inside sentinel_kali (e.g. ~/.aws/credentials, ~/.azure, or ~/.config/gcloud).",
                )
        elif tool_lower == "kubescape" and target.lower() in ("cluster", "k8s", "kubernetes", "current-context"):
            if not resolved_kube_ctx:
                env_info = inspect_kali_tool_environment("kubescape", target)
                resolved_kube_ctx = str(env_info.get("kube_context") or "").strip()
            if not resolved_kube_ctx:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Kubescape cluster scan requires a configured kubectl context (--kube-context) or a local manifest directory path.",
                )

    try:
        spec = build_kali_command_spec(
            tool=tool,
            target=target,
            extra_args=extra,
            profile=profile,
            auth_header=request.auth_header,
            cookie=request.cookie,
            ssrf_param=request.ssrf_param,
            kube_context=resolved_kube_ctx,
            cloud_profile=request.cloud_profile,
            gitleaks_is_git=gitleaks_is_git,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    meta = ADVANCED_TOOL_PROFILES.get(tool_lower) or {}
    v2_def = TOOL_REGISTRY.get(tool_lower)
    tool_id = int(meta.get("id") or 0) or None
    tool_version = str(meta.get("version") or (v2_def.installed_version if v2_def else "") or "")

    try:
        record_audit_event(
            db,
            action=f"kali.tool.{tool_lower}.{profile}",
            actor="kali-pentester-user",
            resource=target[:256],
            details={"command": spec["command_display"], "tool_id": tool_id, "profile": profile},
        )
        db.commit()
    except Exception:
        db.rollback()

    return {
        "target": target,
        "tool": tool,
        "extra": extra,
        "profile": profile,
        "spec": spec,
        "tool_id": tool_id,
        "tool_version": tool_version,
        "is_cli_info_only": is_cli_info_only,
    }


def _finalize_kali_execution(
    db: Session,
    prep: dict[str, object],
    output_text: str,
    stderr_text: str,
    returncode: int,
    elapsed_seconds: float,
    started_at: str,
    ended_at: str,
    exec_status: str = "COMPLETED",
) -> KaliScanResult:
    """Normalize streams, redact secrets, parse JSON reports, persist findings, and collect /tmp files."""
    target = str(prep["target"])
    tool = str(prep["tool"])
    extra = str(prep["extra"])
    profile = str(prep["profile"])
    spec = prep["spec"]  # type: ignore[assignment]
    cmd_display = str(spec["command_display"])  # type: ignore[index]
    report_paths: list[str] = list(spec.get("report_paths") or [])  # type: ignore[union-attr]
    tool_id = prep.get("tool_id")
    tool_version = str(prep.get("tool_version") or "")

    output_text = redact_sensitive_output(output_text or "")
    stderr_text = redact_sensitive_output(stderr_text or "")

    bridge_failed = returncode == -1 and "Failed to connect" in stderr_text
    missing_binary = (
        returncode == 127
        or "No such file or directory" in stderr_text
        or ": not found" in stderr_text
    )

    if bridge_failed and not output_text:
        output_text = (
            f"{stderr_text}\n\n"
            "If you are viewing the hosted Render UI (owasp-sentinel.onrender.com), "
            "Render cannot access your laptop's local 127.0.0.1:5001 Docker container directly.\n"
            "Connect your local backend (port 8001) via ngrok or ensure the sentinel_kali Docker container is running."
        )
    elif missing_binary and not output_text:
        output_text = (
            f"Tool '{tool}' is not installed in the active Kali container/host.\n\n"
            f"Add it to docker/kali/Dockerfile or switch to an 'Installed' tool in the dropdown."
        )

    combined_msg = f"{output_text}\n{stderr_text}"
    tool_lower = tool.lower()
    if tool_lower == "jwt-tool" and "No JWT provided" in combined_msg:
        output_text = (
            f"{output_text.rstrip()}\n\n"
            "[Hint] jwt-tool expects a JWT token (eyJ...). Paste a JWT in Target URL/IP or Extra Arguments (e.g. eyJ... -M at)."
        ).lstrip()
    elif tool_lower == "shodan" and "shodan init" in combined_msg:
        output_text = (
            f"{output_text.rstrip()}\n\n"
            "[Hint] Shodan CLI requires an API key. Run 'docker exec sentinel_kali shodan init <API_KEY>' once to enable queries."
        ).lstrip()
    elif tool_lower == "censys" and "No API ID or API secret configured" in combined_msg:
        output_text = (
            f"{output_text.rstrip()}\n\n"
            "[Hint] Censys CLI requires API credentials configured inside sentinel_kali ('censys config' or CENSYS_API_ID/CENSYS_API_SECRET)."
        ).lstrip()

    report_payload = ""
    if not bridge_failed and not missing_binary and not prep.get("is_cli_info_only"):
        if report_paths:
            report_payload = redact_sensitive_output(
                collect_report_payload_on_kali(report_paths, output_text)
            )
            if (
                tool_lower in ("subfinder", "assetfinder", "amass", "waybackurls", "gau")
                and report_payload
                and len(report_payload) > len(output_text)
            ):
                output_text = report_payload
        else:
            report_payload = output_text

    findings_saved = 0
    findings_preview: list[dict[str, object]] = []
    if not bridge_failed and not missing_binary and (output_text or report_payload):
        try:
            findings_saved, findings_preview = _persist_single_kali_tool_findings(
                db=db,
                tool=tool,
                target=target,
                extra=extra,
                command_ran=cmd_display,
                output_text=output_text,
                stderr_text=stderr_text,
                returncode=returncode,
                elapsed_seconds=elapsed_seconds,
                tool_version=tool_version,
                parse_payload=report_payload,
            )
        except Exception as exc:
            logger.warning("Failed persisting single-tool Kali findings for %s: %s", tool, exc)

    output_files: list[KaliOutputFileItem] = []
    if not bridge_failed:
        try:
            target_norm = target.removeprefix("dir:").removeprefix("file:").removeprefix("sbom:").rstrip("/")
            roots = list(report_paths)
            for r in extract_output_roots_from_execution(cmd_display, output_text, stderr_text):
                r_norm = r.rstrip("/")
                # Exclude the scanned input directory/file itself (e.g. /tmp/lab_repo) from report output files
                if r_norm == target_norm or r_norm.startswith(f"{target_norm}/"):
                    continue
                if r not in roots:
                    roots.append(r)
            if roots:
                raw_files = list_kali_output_files(roots)
                output_files = [KaliOutputFileItem(**item) for item in raw_files]
        except Exception as exc:
            logger.debug("Output file discovery skipped for %s: %s", tool, exc)

    return KaliScanResult(
        target=target,
        tool_executed=tool,
        command_ran=cmd_display,
        output=output_text,
        stderr=stderr_text,
        returncode=returncode,
        elapsed_seconds=elapsed_seconds,
        timestamp=ended_at,
        tool_available=not bridge_failed and not missing_binary,
        findings_saved=findings_saved,
        output_files=output_files,
        tool_id=tool_id,  # type: ignore[arg-type]
        tool_version=tool_version,
        profile=profile,
        start_time=started_at,
        end_time=ended_at,
        execution_status=exec_status,
        findings_preview=findings_preview,
    )


def _prepare_subfinder_clean_cmd(prep: dict[str, object], cmd_arg: object) -> object:
    """Clear stale /tmp/subfinder_out.txt before running subfinder so prior targets never mix."""
    if str(prep.get("tool") or "").lower() != "subfinder":
        return cmd_arg
    spec = prep.get("spec")
    report_paths = list((spec or {}).get("report_paths") or []) if isinstance(spec, dict) else []
    safe_rm = [f"rm -f {shlex.quote(rp)}" for rp in report_paths if isinstance(rp, str) and rp.startswith("/tmp/")]
    if not safe_rm or not isinstance(cmd_arg, str):
        return cmd_arg
    return f"{' && '.join(safe_rm)} && {cmd_arg}"


@router.post("/execute", response_model=KaliScanResult)
def execute_kali_tool(request: KaliScanRequest, db: Session = Depends(get_db)):
    prep = _prepare_kali_execution(request, db)
    spec = prep["spec"]  # type: ignore[assignment]
    started_at = datetime.now(timezone.utc).isoformat()
    result = run_tool_on_kali(_prepare_subfinder_clean_cmd(prep, spec["argv"]))  # type: ignore[index]
    ended_at = datetime.now(timezone.utc).isoformat()
    rc = int(result.get("returncode", 0))
    return _finalize_kali_execution(
        db=db,
        prep=prep,
        output_text=str(result.get("stdout", "")),
        stderr_text=str(result.get("stderr", "")),
        returncode=rc,
        elapsed_seconds=float(result.get("elapsed_seconds", 0.0) or 0.0),
        started_at=started_at,
        ended_at=ended_at,
        exec_status="COMPLETED" if rc == 0 else "COMPLETED_WITH_EXIT_CODE",
    )


@router.post("/execute-async")
def start_kali_tool_async(request: KaliScanRequest, db: Session = Depends(get_db)):
    """Start a shell-free background job inside sentinel_kali so UI can stream stdout/stderr and cancel."""
    prep = _prepare_kali_execution(request, db)
    spec = prep["spec"]  # type: ignore[assignment]
    base_url = get_kali_api_url()
    cmd_arg = _prepare_subfinder_clean_cmd(prep, spec["argv"])  # type: ignore[index]
    is_argv = isinstance(cmd_arg, list)
    exec_argv = (
        cmd_arg
        if (is_argv and cmd_arg and cmd_arg[0] in ("sh", "/bin/sh", "bash"))
        else (["sh", "-c", 'exec "$@" </dev/null', "_", *cmd_arg] if is_argv else cmd_arg)
    )
    try:
        resp = requests.post(
            f"{base_url}/api/exec",
            json={
                "command": exec_argv,
                "shell": not is_argv,
                "background": True,
                "timeout": 7200,
            },
            headers={"ngrok-skip-browser-warning": "true"},
            timeout=15,
        )
        resp.raise_for_status()
        data = resp.json()
        job_id = str(data.get("job_id") or "")
        if not job_id:
            raise RuntimeError("No job_id returned from sentinel_kali /api/exec")
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Failed to launch background Kali job: {exc}",
        ) from exc

    started_at = datetime.now(timezone.utc).isoformat()
    _ASYNC_JOB_META[job_id] = {
        "prep": prep,
        "started_at": started_at,
        "started_mono": time.monotonic(),
        "base_url": base_url,
        "finalized": None,
    }
    return {
        "job_id": job_id,
        "tool": prep["tool"],
        "tool_id": prep.get("tool_id"),
        "tool_version": prep.get("tool_version"),
        "profile": prep.get("profile"),
        "command_ran": spec["command_display"],  # type: ignore[index]
        "start_time": started_at,
        "status": "RUNNING",
    }


@router.get("/jobs/{job_id}")
def get_kali_job_status(job_id: str, db: Session = Depends(get_db)):
    """Poll a background Kali single-tool job with separate stdout/stderr and auto-finalization."""
    meta = _ASYNC_JOB_META.get(job_id)
    if not meta:
        raise HTTPException(status_code=404, detail="Kali job not found.")
    if meta.get("finalized") is not None:
        return meta["finalized"]

    base_url = str(meta["base_url"])
    headers = {"ngrok-skip-browser-warning": "true"}
    try:
        st_resp = requests.get(f"{base_url}/api/jobs/{job_id}", headers=headers, timeout=10)
        st_resp.raise_for_status()
        st_data = st_resp.json()
        jstatus = str(st_data.get("status") or "running").lower()
        is_terminal = jstatus in {"succeeded", "failed", "canceled", "timed_out", "orphaned"}
        line_limit = 1_000_000 if is_terminal else 1000
        out_resp = requests.get(f"{base_url}/api/jobs/{job_id}/output?lines={line_limit}", headers=headers, timeout=30)
        out_json = out_resp.json() if out_resp.status_code == 200 else {}
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"Failed querying Kali job {job_id}: {exc}") from exc

    stdout_txt = "\n".join(str(x) for x in (out_json.get("stdout") or []))
    if is_terminal and st_data.get("output_truncated") and st_data.get("output_path"):
        full_log = read_full_kali_job_log(str(st_data["output_path"]))
        if full_log and len(full_log) > len(stdout_txt):
            stdout_txt = full_log
    stdout_txt = redact_sensitive_output(stdout_txt)
    stderr_txt = redact_sensitive_output("\n".join(str(x) for x in (out_json.get("stderr") or [])))
    elapsed = round(time.monotonic() - float(meta["started_mono"]), 2)
    prep = meta["prep"]  # type: ignore[assignment]
    spec = prep["spec"]  # type: ignore[index]

    if not is_terminal:
        return {
            "job_id": job_id,
            "status": "RUNNING",
            "execution_status": "RUNNING",
            "tool_executed": prep["tool"],  # type: ignore[index]
            "tool_id": prep.get("tool_id"),
            "tool_version": prep.get("tool_version"),
            "profile": prep.get("profile"),
            "target": prep["target"],  # type: ignore[index]
            "command_ran": spec["command_display"],
            "output": stdout_txt,
            "stderr": stderr_txt,
            "elapsed_seconds": elapsed,
            "start_time": meta["started_at"],
        }

    rc = int(st_data.get("return_code") if st_data.get("return_code") is not None else (0 if jstatus == "succeeded" else 1))
    ended_at = datetime.now(timezone.utc).isoformat()
    exec_status = "CANCELLED" if jstatus == "canceled" else ("COMPLETED" if rc == 0 else "FAILED")
    final_res = _finalize_kali_execution(
        db=db,
        prep=prep,  # type: ignore[arg-type]
        output_text=stdout_txt,
        stderr_text=stderr_txt,
        returncode=rc,
        elapsed_seconds=elapsed,
        started_at=str(meta["started_at"]),
        ended_at=ended_at,
        exec_status=exec_status,
    ).model_dump()
    final_res["job_id"] = job_id
    final_res["status"] = exec_status
    meta["finalized"] = final_res
    return final_res


@router.post("/jobs/{job_id}/cancel")
def cancel_kali_job(job_id: str):
    """Terminate a running single-tool Kali job inside sentinel_kali immediately."""
    meta = _ASYNC_JOB_META.get(job_id)
    base_url = str(meta["base_url"]) if meta else get_kali_api_url()
    try:
        r = requests.post(
            f"{base_url}/api/jobs/{job_id}/cancel",
            headers={"ngrok-skip-browser-warning": "true"},
            timeout=10,
        )
        return {"job_id": job_id, "cancelled": r.status_code < 400, "status": "CANCELLED"}
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"Failed cancelling Kali job {job_id}: {exc}") from exc


@router.get("/files")
def list_generated_output_files(
    paths: str | None = Query(
        None,
        description="Optional comma-separated /tmp/ paths to inspect; defaults to known generated report locations",
    ),
):
    """List saved tool output files (.html, .json, .txt, .xml, etc.) inside sentinel_kali:/tmp/."""
    roots = [p.strip() for p in paths.split(",") if p.strip()] if paths else None
    files = list_kali_output_files(roots)
    return {"files": files, "count": len(files)}


@router.get("/files/content")
def get_generated_output_file_content(
    path: str = Query(..., description="Absolute container path under /tmp/"),
    download: bool = Query(False, description="When true, return raw file as an attachment download"),
):
    """View or download one saved tool output file from sentinel_kali:/tmp/."""
    try:
        info = read_kali_output_file(
            path,
            max_bytes=200_000_000,
            preview_bytes=None if download else 1_500_000,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except FileNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed reading container file: {exc}",
        ) from exc

    if download:
        safe_name = str(info["name"]).replace('"', "_")
        return Response(
            content=info["raw_bytes"],
            media_type=str(info["mime_type"]),
            headers={"Content-Disposition": f'attachment; filename="{safe_name}"'},
        )

    return {
        "path": info["path"],
        "name": info["name"],
        "size": info["size"],
        "truncated": bool(info.get("truncated", False)),
        "mime_type": info["mime_type"],
        "is_html": info["is_html"],
        "is_json": info["is_json"],
        "content": info["text"],
    }


@router.post("/verify-all", response_model=KaliScanResult)
def verify_all_tools_endpoint(request: KaliVerifyAllRequest):
    """Run a quick flag check (default -h) across every tool in TOOL_CATALOG."""
    res = verify_all_kali_tools(TOOL_CATALOG, request.flag)
    return KaliScanResult(
        target="all-kali-tools",
        tool_executed="verify-all",
        command_ran=res["command_ran"],
        output=res["output"],
        stderr=res["stderr"],
        returncode=res["returncode"],
        elapsed_seconds=res["elapsed_seconds"],
        timestamp=datetime.now(timezone.utc).isoformat(),
        tool_available=res["tool_available"],
    )
