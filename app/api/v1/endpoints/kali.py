"""OWASP Sentinel - Kali Pentester API Endpoint."""

from __future__ import annotations

import logging
import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.core.exceptions import SentinelException
from app.models.db.asset import AuthorizedAsset
from app.models.db.scan import ScanJob
from app.services.asset_service import check_target_authorization
from app.services.owasp_v2.applicability import parse_target
from app.services.owasp_v2.finding_persistence import persist_verified_findings_for_scan
from app.services.owasp_v2.finding_verifier import verify_and_deduplicate
from app.services.owasp_v2.result_parser import parse_tool_output
from app.services.path_finder_service import validate_target_ssrf_safety

from app.kali_bridge import (
    build_kali_command,
    check_catalog_tools_on_kali,
    check_kali_health,
    extract_output_roots_from_execution,
    get_kali_api_url,
    get_kali_mcp_logs_and_processes,
    list_kali_output_files,
    read_kali_output_file,
    run_tool_on_kali,
    verify_all_kali_tools,
)

logger = logging.getLogger("sentinel.kali")
router = APIRouter()


class KaliScanRequest(BaseModel):
    target: str = Field(..., description="Target URL, IP, or hostname to scan")
    tool: str = Field(..., description="Name of the Kali tool to execute")
    extra_args: str = Field("", description="Additional CLI flags to append")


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
    if not output_text or any(tok in extra.split() for tok in ("-h", "--help", "--version", "-V")):
        return 0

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
        return 0

    verified = verify_and_deduplicate(parsed)
    if not verified:
        return 0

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
        return 0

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

    persisted, _ = persist_verified_findings_for_scan(
        db=db,
        verified_findings=verified,
        target_id=asset.id,
        scan_job_id=scan_job.id,
        v2_scan_id=None,
        source_label=f"Kali Pentester ({tool})",
        tool_records_override=[tool_record],
    )
    return len(persisted)


@router.post("/execute", response_model=KaliScanResult)
def execute_kali_tool(request: KaliScanRequest, db: Session = Depends(get_db)):
    target = request.target.strip()
    tool = request.tool.strip()
    extra = request.extra_args.strip()

    if not target:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Target URL or IP is required.",
        )

    # Explicit authorization & controlled testing scope enforcement for active CSRF/SSRF tools
    extra_tokens = extra.split()
    is_cli_info_only = any(tok in ("-h", "--help", "--version", "-v", "version", "help") for tok in extra_tokens)
    if tool.lower() in ("xsrfprobe", "ssrfmap") and not is_cli_info_only:
        req_target = target
        if tool.lower() == "ssrfmap" and "://" not in target and not target.startswith("/"):
            req_target = target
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
        except SentinelException as exc:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail={"error": "SSRF Protection Blocked", "code": exc.code, "message": exc.message},
            ) from exc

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

    findings_saved = 0
    if not bridge_failed and not missing_binary and output_text:
        try:
            findings_saved = _persist_single_kali_tool_findings(
                db=db,
                tool=tool,
                target=target,
                extra=extra,
                command_ran=cmd,
                output_text=output_text,
                stderr_text=stderr_text,
                returncode=returncode,
                elapsed_seconds=result.get("elapsed_seconds", 0.0),
            )
        except Exception as exc:
            logger.warning("Failed persisting single-tool Kali findings for %s: %s", tool, exc)

    output_files: list[KaliOutputFileItem] = []
    if not bridge_failed:
        try:
            roots = extract_output_roots_from_execution(cmd, output_text, stderr_text)
            if roots:
                raw_files = list_kali_output_files(roots)
                output_files = [KaliOutputFileItem(**item) for item in raw_files]
        except Exception as exc:
            logger.debug("Output file discovery skipped for %s: %s", tool, exc)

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
        findings_saved=findings_saved,
        output_files=output_files,
    )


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
        info = read_kali_output_file(path)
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
