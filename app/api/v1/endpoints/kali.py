"""OWASP Sentinel - Kali Pentester API Endpoint."""

from __future__ import annotations

import logging
from datetime import datetime, timezone

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.exceptions import SentinelException
from app.db.session import get_db
from app.kali_bridge import (
    build_kali_command,
    check_catalog_tools_on_kali,
    check_kali_health,
    get_kali_api_url,
    get_kali_mcp_logs_and_processes,
    run_tool_on_kali,
    verify_all_kali_tools,
)
from app.models.db.asset import AuthorizedAsset
from app.models.db.scan import ScanJob
from app.services.asset_service import check_target_authorization
from app.services.audit_service import record_audit_event
from app.services.path_finder_service import validate_target_ssrf_safety
from app.services.path_finder_state import state_store

logger = logging.getLogger("sentinel.kali")
router = APIRouter()


class KaliScanRequest(BaseModel):
    target: str = Field(..., description="Target URL, IP, or hostname to scan")
    tool: str = Field(..., description="Name of the Kali tool to execute")
    extra_args: str = Field("", description="Additional CLI flags to append")


class KaliVerifyAllRequest(BaseModel):
    flag: str = Field("-h", description="CLI flag (e.g. -h) to verify all cataloged tools")


class FullPipelineScanRequest(BaseModel):
    target: str = Field(..., description="Authorized target URL, hostname, or IP")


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


TOOL_CATALOG: dict[str, list[dict[str, str]]] = {
    "Network Reconnaissance & Scanning": [
        {"name": "nmap", "description": "Network mapper & service scanner", "example_args": "-p- -sV -sC -A -T4 -Pn --script vuln"},
        {"name": "rustscan", "description": "Ultra-fast port scanner", "example_args": "--ulimit 5000 -- -sV -sC -A"},
        {"name": "masscan", "description": "High-speed internet-scale port scanner", "example_args": "-p1-65535 --rate 10000 -oJ /tmp/masscan_out.json"},
        {"name": "autorecon", "description": "Comprehensive automated recon", "example_args": '--nmap-append="-p- -sV -sC -A"'},
        {"name": "amass", "description": "Subdomain enumeration & OSINT", "example_args": "-active -brute -oA /tmp/amass_out"},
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
    """Return the categorized Kali tool catalog directly."""
    return TOOL_CATALOG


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


@router.post("/execute", response_model=KaliScanResult)
def execute_kali_tool(request: KaliScanRequest):
    target = request.target.strip()
    tool = request.tool.strip()
    extra = request.extra_args.strip()

    if not target:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Target URL or IP is required.",
        )

    cmd = build_kali_command(tool, target, extra)
    result = run_tool_on_kali(cmd)

    output_text = result.get("stdout", "")
    stderr_text = result.get("stderr", "")
    returncode = result.get("returncode", 0)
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
            f"⚠️ Tool '{tool}' is not installed in the active Kali container/host.\n\n"
            f"Add it to docker/kali/Dockerfile (e.g. apt-get install -y {tool}) and rebuild, "
            f"or switch to an 'Installed' tool in the dropdown (check 'Installed only')."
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

    return KaliScanResult(
        target=target,
        tool_executed=tool,
        command_ran=cmd,
        output=output_text,
        stderr=stderr_text,
        returncode=returncode,
        elapsed_seconds=result.get("elapsed_seconds", 0.0),
        timestamp=datetime.now(timezone.utc).isoformat(),
        tool_available=not bridge_failed and not missing_binary,
    )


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


@router.post("/full-pipeline-scan")
async def start_full_owasp_pipeline_scan(
    request: FullPipelineScanRequest,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
):
    """Validate SSRF & ScopeGrant clearance, create a ScanJob, and launch the 76-tool OWASP pipeline."""
    target = request.target.strip()
    if not target:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Target URL, hostname, or IP is required.",
        )

    # 1. SSRF Safety Guard
    try:
        validate_target_ssrf_safety(target)
    except SentinelException as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={"error": "SSRF Protection Blocked", "code": exc.code, "message": exc.message},
        ) from exc

    # 2. ScopeGrant & AuthorizedAsset Verification
    clearance = check_target_authorization(db=db, target=target)
    if not clearance.is_authorized or not clearance.asset_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "error": "Unauthorized Target",
                "code": clearance.status,
                "message": clearance.reason,
            },
        )

    asset = db.get(AuthorizedAsset, clearance.asset_id)
    if not asset or not asset.scope_grant:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Authorized asset or linked scope grant not found.",
        )
    scope = asset.scope_grant

    # 3. Create ScanJob record with PENDING status
    from app.services.pipeline import TOOL_COMMANDS

    scan = ScanJob(
        target_id=asset.id,
        scope_grant_id=scope.id,
        status="PENDING",
        total_checks=len(TOOL_COMMANDS),
        scan_metadata={
            "pipeline": "full-76-tool-owasp",
            "target_input": target,
            "scope_code": scope.scope_code,
            "tools_completed": 0,
            "total_tools": len(TOOL_COMMANDS),
            "current_tool": "queued",
        },
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)

    record_audit_event(
        db=db,
        event_type="FULL_PIPELINE_SCAN_STARTED",
        actor=scope.authorized_by,
        target_id=asset.id,
        scope_id=scope.id,
        description=f"Full 76-Tool OWASP Pipeline started for '{target}' (Scan ID: {scan.id}).",
        metadata={"scan_id": scan.id, "target": target},
    )

    # 4. Dispatch to Celery worker (or graceful async BackgroundTasks fallback if Redis is offline)
    from app.worker.tasks import execute_full_pipeline_and_persist, run_full_pipeline_task

    if state_store.is_redis_available():
        try:
            run_full_pipeline_task.delay(target, scan.id)
        except Exception as exc:
            logger.warning("Celery dispatch failed (%s); falling back to FastAPI background task.", exc)
            background_tasks.add_task(execute_full_pipeline_and_persist, target, scan.id)
    else:
        background_tasks.add_task(execute_full_pipeline_and_persist, target, scan.id)

    return {"message": "Pipeline started", "scan_id": scan.id}


@router.get("/full-pipeline-scan/{scan_id}")
def get_full_owasp_pipeline_status(
    scan_id: str,
    db: Session = Depends(get_db),
):
    """Return live progress and completion status for a Full 76-Tool OWASP Pipeline scan."""
    scan = db.get(ScanJob, scan_id)
    if not scan:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Scan '{scan_id}' not found.",
        )
    meta = scan.scan_metadata or {}
    return {
        "scan_id": scan.id,
        "status": scan.status,
        "total_tools": int(meta.get("total_tools") or scan.total_checks or 76),
        "completed_tools": int(meta.get("tools_completed") or 0),
        "current_tool": str(meta.get("current_tool") or ""),
        "findings_count": int(meta.get("findings_count") if meta.get("findings_count") is not None else scan.failed_checks),
        "error_message": scan.error_message,
    }
