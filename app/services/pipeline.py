"""OWASP Sentinel - Full 76-Tool Pipeline Orchestrator (Layer 2).

Defines TOOL_COMMANDS across all 76 cataloged tools and runs them concurrently inside
sentinel_kali via asyncio.gather with graceful per-tool exception isolation.
"""

from __future__ import annotations

import asyncio
import logging
import shlex
from typing import Callable

from app.kali_bridge import normalize_target_for_tool, run_tool_on_kali

logger = logging.getLogger("sentinel.pipeline")

# Complete 76-tool command registry (`{target}` placeholder replaced safely per target).
# Tools requiring local files, memory dumps, raw hardware/daemon access, or interactive shells
# are explicitly skipped so automated remote pipeline runs never stall or fail.
TOOL_COMMANDS: dict[str, str] = {
    # 1. Network Reconnaissance & Scanning (14)
    "nmap": "nmap -F -sV -sC -T4 -Pn --script vuln {target}",
    "rustscan": "rustscan -a {target} --ulimit 5000 --timeout 2000 -- -sV -sC",
    "masscan": "masscan {target} --top-ports 100 --rate 2000",
    "autorecon": "autorecon --disable-keyboard-control --disable-sanity-checks --timeout 2 --target-timeout 2 -o /tmp/autorecon_pipe {target}",
    "amass": "amass enum -passive -timeout 1 -d {target}",
    "subfinder": "subfinder -d {target} -silent",
    "fierce": "fierce --domain {target}",
    "dnsenum": "dnsenum --noreverse --threads 5 {target}",
    "dnsrecon": "dnsrecon -d {target} -t std",
    "theharvester": "theHarvester -d {target} -b crtsh,hackertarget,urlscan -l 100",
    "responder": "echo 'Skipped (requires local LAN interface capture)'",
    "enum4linux-ng": "enum4linux-ng -A {target}",
    "whois": "whois --no-recursion -H {target}",
    "showmount": "showmount -e {target}",
    # 2. Web Application Security (21)
    "gobuster": "gobuster dir -u {target} -w /usr/share/wordlists/dirb/common.txt -t 40 -k --no-error --np",
    "feroxbuster": "feroxbuster -u {target} -w /usr/share/wordlists/dirb/common.txt -t 40 -d 2 -k --smart --no-state --time-limit 90s",
    "ffuf": "ffuf -u {target}/FUZZ -w /usr/share/wordlists/dirb/common.txt -mc 200,204,301,302,307,401,403 -t 40 -maxtime 90",
    "dirsearch": "dirsearch -u {target} --no-color -q --max-time=90 -t 40",
    "nuclei": "nuclei -u {target} -severity critical,high,medium -stats -rl 50 -c 25",
    "nikto": "nikto -h {target} -Tuning 123bde -maxtime 90s",
    "sqlmap": "sqlmap -u {target} --batch --crawl=2 --level=2 --risk=1 --threads=5 --random-agent",
    "wpscan": "wpscan --url {target} --no-banner --enumerate vp,u --random-user-agent",
    "dalfox": "dalfox url {target} --silence --mining-dom",
    "commix": "/usr/bin/commix --url={target} --crawl=2 --batch --level=1",
    "nosqlmap": "echo 'Skipped (interactive target parameter setup required)'",
    "jaeles": "jaeles scan -s /root/.jaeles/base-signatures/probe -c 20 -u {target}",
    "whatweb": "whatweb -a 3 {target}",
    "wafw00f": "wafw00f {target} -v",
    "arjun": "arjun -u {target} -m GET --stable",
    "httpx": "httpx -u {target} -tech-detect -status-code -title -web-server -cdn -silent",
    "katana": "katana -u {target} -jc -d 2 -ef woff,css,png,svg,jpg,woff2,jpeg,gif -silent",
    "gospider": "gospider -s {target} -d 2 -t 10 -c 5 --js --sitemap --robots",
    "testssl.sh": "testssl --color 0 --warnings off --connect-timeout 5 --openssl-timeout 5 --vulnerable --headers {target}",
    "jwt-tool": "jwt_tool {target} -M at -np",
    "zap-cli": "zaproxy -cmd -quickurl {target} -quickout /tmp/zap_pipe.html",
    # 3. Authentication & Password Security (9)
    "hydra": "echo 'Skipped (requires authorized credential brute-force wordlist & service)'",
    "john": "echo 'Skipped (requires local hash file)'",
    "hashcat": "echo 'Skipped (requires local hash file)'",
    "medusa": "echo 'Skipped (requires authorized credential wordlist & service)'",
    "patator": "echo 'Skipped (requires authorized credential wordlist & service)'",
    "crackmapexec": "nxc smb {target} --shares",
    "smbmap": "smbmap -H {target} -u '' -p ''",
    "evil-winrm": "echo 'Skipped (requires interactive WinRM credentials)'",
    "hash-identifier": "echo 'Skipped (requires hash string input)'",
    # 4. Binary Analysis & Reverse Engineering (8)
    "gdb": "echo 'Skipped (requires local ELF binary)'",
    "radare2": "echo 'Skipped (requires local binary)'",
    "ghidra": "echo 'Skipped (requires local binary)'",
    "binwalk": "echo 'Skipped (requires local firmware/binary file)'",
    "checksec": "echo 'Skipped (requires local binary)'",
    "strings": "echo 'Skipped (requires local binary)'",
    "objdump": "echo 'Skipped (requires local binary)'",
    "ROPgadget": "echo 'Skipped (requires local binary)'",
    "pwntools": "echo 'Skipped (requires local binary)'",
    # 5. Cloud & Container Security (7)
    "prowler": "echo 'Skipped (requires cloud provider IAM credentials)'",
    "scout-suite": "echo 'Skipped (requires cloud provider IAM credentials)'",
    "trivy": "trivy repo --severity HIGH,CRITICAL --format json {target}",
    "kube-hunter": "kube-hunter --remote {target} --active",
    "kube-bench": "echo 'Skipped (requires local Kubernetes control plane node)'",
    "docker-bench-security": "echo 'Skipped (host CIS Docker audit only)'",
    "checkov": "echo 'Skipped (requires local IaC repository directory)'",
    # 6. CTF & Forensics (6)
    "volatility": "echo 'Skipped (requires local memory dump)'",
    "foremost": "echo 'Skipped (requires local image/file)'",
    "steghide": "echo 'Skipped (requires local stego file)'",
    "exiftool": "exiftool -ver",
    "autopsy": "echo 'Skipped (GUI platform)'",
    "sleuthkit": "echo 'Skipped (requires local disk image)'",
    # 7. Bug Bounty & OSINT Arsenal (10)
    "sherlock": "echo 'Skipped (requires target username)'",
    "spiderfoot": "spiderfoot -s {target} -t DOMAIN_NAME,IP_ADDRESS -m sfp_dnsresolve,sfp_whois -o csv -q",
    "shodan": "shodan domain {target}",
    "censys": "censys view {target}",
    "subjack": "echo 'Skipped (requires subdomains list)'",
    "trufflehog": "trufflehog git {target} --json",
    "waybackurls": "sh -c 'printf \"%s\\n\" {target} | waybackurls | head -n 100'",
    "gau": "gau {target} --threads 3 --subs",
    "searchsploit": "searchsploit --disable-colour --id {target}",
    "msfconsole": "msfconsole -q -x \"version; search {target}; exit\"",
}


async def execute_docker_tool(tool_name: str, command: str, timeout: int = 180) -> str:
    """Execute a single formatted tool command inside sentinel_kali asynchronously."""
    if command.startswith("echo 'Skipped"):
        return command.replace("echo ", "").strip("'")

    res = await asyncio.to_thread(run_tool_on_kali, command, timeout)
    out = (res.get("stdout") or "").strip()
    err = (res.get("stderr") or "").strip()
    if out and err:
        return f"{out}\n{err}"
    return out or err


def _format_command_for_target(tool_name: str, template: str, raw_target: str) -> str:
    """Format `{target}` safely according to tool host vs URL requirements."""
    if "{target}" not in template:
        return template
    norm = normalize_target_for_tool(tool_name, raw_target)
    if tool_name == "ffuf":
        norm = norm.rstrip("/")
    elif tool_name == "msfconsole":
        return f"msfconsole -q -x {shlex.quote(f'version; search {norm}; exit')}"
    return template.replace("{target}", shlex.quote(norm))


async def run_full_owasp_pipeline(
    target: str,
    on_progress: Callable[[int, int, str], None] | None = None,
) -> dict[str, str]:
    """Run all 76 cataloged tool commands concurrently via asyncio.gather."""
    semaphore = asyncio.Semaphore(10)
    total = len(TOOL_COMMANDS)
    completed = 0

    async def _run_one(tool_name: str, template: str) -> tuple[str, str]:
        nonlocal completed
        cmd = _format_command_for_target(tool_name, template, target)
        async with semaphore:
            try:
                output = await execute_docker_tool(tool_name, cmd)
                return tool_name, output
            except Exception as exc:
                logger.warning("Pipeline tool '%s' raised error for '%s': %s", tool_name, target, exc)
                return tool_name, f"ERROR: {exc}"
            finally:
                completed += 1
                if on_progress is not None:
                    try:
                        on_progress(completed, total, tool_name)
                    except Exception:
                        pass

    pairs = await asyncio.gather(*(_run_one(name, tpl) for name, tpl in TOOL_COMMANDS.items()))
    return dict(pairs)

