"""OWASP Pipeline V2 — Centralized 77-Tool Registry.

Defines all 77 cataloged security tools with structured metadata:
- Tool name & executable aliases inside sentinel_kali
- Category & 15-phase assignment
- Description
- Structured command arguments (argument arrays, zero fake commands)
- Input requirements, dependencies, applicability conditions
- Independent timeout, risk level, output format, enabled status

Includes real executable verification against sentinel_kali.
"""

from __future__ import annotations

import enum
import logging
import shlex
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from app.kali_bridge import TOOL_BINARY_ALIASES, run_tool_on_kali
from app.services.owasp_v2.dependency_manager import PipelinePhase

logger = logging.getLogger("sentinel.owasp_v2.registry")


class TargetType(enum.Enum):
    """Input target type expected by a tool."""

    URL = "url"
    DOMAIN = "domain"
    IP = "ip"
    HOST = "host"
    LOCAL_FILE = "local_file"
    CONTAINER = "container"
    REPOSITORY = "repository"
    USERNAME = "username"
    HASH_STRING = "hash_string"
    JWT_TOKEN = "jwt_token"


class RiskLevel(enum.Enum):
    """Operational risk level for authorization gating."""

    PASSIVE = "passive"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    DESTRUCTIVE = "destructive"


@dataclass
class ToolDefinition:
    """Complete, declarative specification of one security tool."""

    name: str
    display_name: str
    category: str
    description: str
    phase: PipelinePhase
    target_type: TargetType
    risk_level: RiskLevel
    binary_name: str
    command_args: list[str] = field(default_factory=list)
    version_args: list[str] = field(default_factory=lambda: ["--version"])
    input_requirements: list[str] = field(default_factory=list)
    dependencies: list[str] = field(default_factory=list)
    applicability_conditions: dict[str, Any] = field(default_factory=dict)
    timeout_seconds: Optional[int] = None
    output_format: str = "text"
    enabled: bool = True
    skip_reason: str = ""
    requires_scheme: Optional[str] = None
    requires_ports: tuple[int, ...] = field(default_factory=tuple)
    requires_tech: Optional[str] = None
    requires_intrusive_auth: bool = False
    owasp_categories: list[str] = field(default_factory=list)
    argv_builder: Optional[Callable[[Any], list[str]]] = None

    def to_metadata_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "display_name": self.display_name,
            "category": self.category,
            "description": self.description,
            "phase_number": int(self.phase),
            "phase_name": self.phase.name,
            "binary_name": self.binary_name,
            "command_args": self.command_args,
            "input_requirements": self.input_requirements,
            "dependencies": self.dependencies,
            "applicability_conditions": self.applicability_conditions,
            "timeout_seconds": self.timeout_seconds,
            "risk_level": self.risk_level.value,
            "output_format": self.output_format,
            "enabled": self.enabled,
            "skip_reason": self.skip_reason,
            "owasp_categories": self.owasp_categories,
        }


def _argv_masscan(target_info: Any) -> list[str]:
    ip = target_info.primary_ip or target_info.hostname
    return ["masscan", ip, "--top-ports", "100", "--rate", "1000"]


def _argv_ffuf(target_info: Any) -> list[str]:
    fuzz_url = target_info.base_url.rstrip("/") + "/FUZZ"
    return [
        "ffuf", "-u", fuzz_url,
        "-w", "/usr/share/wordlists/dirb/common.txt",
        "-mc", "200,204,301,302,307,401,403",
        "-t", "25", "-s",
    ]


def _argv_waybackurls(target_info: Any) -> list[str]:
    return [
        "sh", "-c",
        'printf "%s\\n" "$1" | waybackurls | head -n 200',
        "_", target_info.hostname,
    ]


def _argv_sqlmap(target_info: Any) -> list[str]:
    url = target_info.sample_param_url or target_info.base_url
    return [
        "sqlmap", "-u", url, "--batch", "--crawl=2",
        "--level=2", "--risk=1", "--threads=4", "--random-agent",
    ]


def _argv_dalfox(target_info: Any) -> list[str]:
    url = target_info.sample_param_url or target_info.base_url
    return ["dalfox", "url", url, "--silence", "--format", "json", "--mining-dom"]


def _argv_commix(target_info: Any) -> list[str]:
    url = target_info.sample_param_url or target_info.base_url
    args = ["/usr/bin/commix", f"--url={url}", "--batch", "--level=1"]
    if "?" not in url:
        args.append("--crawl=2")
    return args


def _argv_nosqlmap(target_info: Any) -> list[str]:
    host = target_info.hostname
    port = str(target_info.port or (443 if target_info.is_https else 80))
    https_flag = "ON" if target_info.is_https else "OFF"
    uri = target_info.path or "/"
    return [
        "sh", "-c",
        'printf "n\\nn\\nn\\nn\\n" | nosqlmap --victim "$1" --webPort "$2" --https "$3" --uri "$4" --attack 2 --httpMethod GET --verb OFF --injectSize 6 --injectFormat 1 --doTimeAttack OFF --savePath /tmp/nosqlmap_v2',
        "_", host, port, https_flag, uri,
    ]


def _argv_msfconsole(target_info: Any) -> list[str]:
    raw_kw = target_info.primary_service_keyword or target_info.hostname
    query = "".join(c for c in raw_kw if c.isalnum() or c in "._-/: ") or "http"
    return ["msfconsole", "-q", "-x", f"version; search {query}; exit"]


def _argv_nmap(target_info: Any) -> list[str]:
    if target_info.port and target_info.port not in (80, 443):
        return [
            "nmap", "-sV", "-sC", "-T4", "-Pn",
            "-p", f"21,22,23,25,53,80,111,139,443,445,2049,3306,3389,5432,6379,8080,8443,{target_info.port}",
            "--script", "vuln", target_info.hostname,
        ]
    return ["nmap", "-sV", "-sC", "-T4", "-Pn", "--script", "vuln", target_info.hostname]


def _argv_testssl(target_info: Any) -> list[str]:
    port = target_info.port or 443
    endpoint = f"{target_info.hostname}:{port}"
    return [
        "testssl", "--color", "0", "--warnings", "off", "--quiet",
        "--connect-timeout", "8", "--openssl-timeout", "8",
        "--vulnerable", "--headers", endpoint,
    ]


_TOOL_DEFINITIONS: list[ToolDefinition] = [
    # ---------- Phase 2: Network Reconnaissance ----------
    ToolDefinition(
        name="whois", display_name="WHOIS", category="Network Reconnaissance & Scanning",
        description="Domain & IP WHOIS ownership lookup",
        phase=PipelinePhase.NETWORK_RECON, target_type=TargetType.HOST,
        risk_level=RiskLevel.PASSIVE, binary_name="whois",
        command_args=["whois", "--no-recursion", "-H", "{host}"],
        version_args=["--version"],
        input_requirements=["hostname_or_ip"], dependencies=["TARGET_VALIDATION"],
        applicability_conditions={"requires_public_target": True},
        output_format="text",
    ),
    ToolDefinition(
        name="masscan", display_name="Masscan", category="Network Reconnaissance & Scanning",
        description="High-speed internet-scale port scanner",
        phase=PipelinePhase.NETWORK_RECON, target_type=TargetType.IP,
        risk_level=RiskLevel.LOW, binary_name="masscan",
        command_args=["masscan", "{ip}", "--top-ports", "100", "--rate", "1000"],
        version_args=["--version"],
        input_requirements=["resolved_ipv4"], dependencies=["TARGET_VALIDATION"],
        applicability_conditions={"requires_resolved_ip": True},
        output_format="text",
        owasp_categories=["A01"], argv_builder=_argv_masscan,
    ),
    ToolDefinition(
        name="responder", display_name="Responder", category="Network Reconnaissance & Scanning",
        description="LLMNR, NBT-NS and MDNS poisoner",
        phase=PipelinePhase.NETWORK_RECON, target_type=TargetType.HOST,
        risk_level=RiskLevel.HIGH, binary_name="responder",
        command_args=["responder", "-I", "eth0", "-wdv"],
        version_args=["--version"],
        input_requirements=["local_broadcast_interface"],
        enabled=False,
        skip_reason="Requires local Layer-2 LAN broadcast interface capture; inapplicable to remote web/IP targets.",
    ),

    # ---------- Phase 3: Subdomain Discovery ----------
    ToolDefinition(
        name="subfinder", display_name="Subfinder", category="Network Reconnaissance & Scanning",
        description="Fast passive subdomain discovery",
        phase=PipelinePhase.SUBDOMAIN_DISCOVERY, target_type=TargetType.DOMAIN,
        risk_level=RiskLevel.PASSIVE, binary_name="subfinder",
        command_args=["subfinder", "-d", "{host}", "-duc", "-json", "-silent"],
        version_args=["-version"],
        input_requirements=["public_domain"], dependencies=["TARGET_VALIDATION"],
        applicability_conditions={"target_type": "domain", "requires_public_target": True},
        output_format="jsonl",
    ),
    ToolDefinition(
        name="amass", display_name="Amass", category="Network Reconnaissance & Scanning",
        description="Subdomain enumeration & OSINT",
        phase=PipelinePhase.SUBDOMAIN_DISCOVERY, target_type=TargetType.DOMAIN,
        risk_level=RiskLevel.PASSIVE, binary_name="amass",
        command_args=["amass", "enum", "-passive", "-nocolor", "-d", "{host}"],
        version_args=["-version"],
        input_requirements=["public_domain"], dependencies=["TARGET_VALIDATION"],
        applicability_conditions={"target_type": "domain", "requires_public_target": True},
        output_format="text",
    ),
    ToolDefinition(
        name="fierce", display_name="Fierce", category="Network Reconnaissance & Scanning",
        description="DNS reconnaissance",
        phase=PipelinePhase.SUBDOMAIN_DISCOVERY, target_type=TargetType.DOMAIN,
        risk_level=RiskLevel.PASSIVE, binary_name="fierce",
        command_args=["fierce", "--domain", "{host}"],
        version_args=["--help"],
        input_requirements=["public_domain"], dependencies=["TARGET_VALIDATION"],
        applicability_conditions={"target_type": "domain", "requires_public_target": True},
        output_format="text",
    ),
    ToolDefinition(
        name="dnsenum", display_name="DNSenum", category="Network Reconnaissance & Scanning",
        description="DNS information gathering",
        phase=PipelinePhase.SUBDOMAIN_DISCOVERY, target_type=TargetType.DOMAIN,
        risk_level=RiskLevel.PASSIVE, binary_name="dnsenum",
        command_args=["dnsenum", "--noreverse", "--threads", "5", "{host}"],
        version_args=["--help"],
        input_requirements=["public_domain"], dependencies=["TARGET_VALIDATION"],
        applicability_conditions={"target_type": "domain", "requires_public_target": True},
        output_format="text",
    ),
    ToolDefinition(
        name="dnsrecon", display_name="DNSrecon", category="Network Reconnaissance & Scanning",
        description="DNS enumeration & zone transfer",
        phase=PipelinePhase.SUBDOMAIN_DISCOVERY, target_type=TargetType.DOMAIN,
        risk_level=RiskLevel.PASSIVE, binary_name="dnsrecon",
        command_args=["dnsrecon", "-d", "{host}", "-t", "std"],
        version_args=["--version"],
        input_requirements=["public_domain"], dependencies=["TARGET_VALIDATION"],
        applicability_conditions={"target_type": "domain", "requires_public_target": True},
        output_format="text",
    ),
    ToolDefinition(
        name="theharvester", display_name="theHarvester", category="Network Reconnaissance & Scanning",
        description="Email and subdomain harvesting",
        phase=PipelinePhase.SUBDOMAIN_DISCOVERY, target_type=TargetType.DOMAIN,
        risk_level=RiskLevel.PASSIVE, binary_name="theHarvester",
        command_args=["theHarvester", "-d", "{host}", "-b", "crtsh,hackertarget", "-l", "100"],
        version_args=["--help"],
        input_requirements=["public_domain"], dependencies=["TARGET_VALIDATION"],
        applicability_conditions={"target_type": "domain", "requires_public_target": True},
        output_format="text",
    ),

    # ---------- Phase 4: Port and Service Enumeration ----------
    ToolDefinition(
        name="nmap", display_name="Nmap", category="Network Reconnaissance & Scanning",
        description="Network mapper & service scanner",
        phase=PipelinePhase.PORT_AND_SERVICE_ENUM, target_type=TargetType.HOST,
        risk_level=RiskLevel.LOW, binary_name="nmap",
        command_args=["nmap", "-sV", "-sC", "-T4", "-Pn", "--script", "vuln", "{host}"],
        version_args=["--version"],
        input_requirements=["hostname_or_ip"], dependencies=["NETWORK_RECON"],
        applicability_conditions={"target_type": "host_or_ip"},
        output_format="text",
        owasp_categories=["A01", "A02", "A03", "A04", "A08"], argv_builder=_argv_nmap,
    ),
    ToolDefinition(
        name="rustscan", display_name="RustScan", category="Network Reconnaissance & Scanning",
        description="Ultra-fast port scanner",
        phase=PipelinePhase.PORT_AND_SERVICE_ENUM, target_type=TargetType.HOST,
        risk_level=RiskLevel.LOW, binary_name="rustscan",
        command_args=["rustscan", "-a", "{host}", "--ulimit", "5000", "--timeout", "2000", "--", "-sV"],
        version_args=["--version"],
        input_requirements=["hostname_or_ip"], dependencies=["NETWORK_RECON"],
        applicability_conditions={"target_type": "host_or_ip"},
        output_format="text",
        owasp_categories=["A01"],
    ),
    ToolDefinition(
        name="showmount", display_name="Showmount", category="Network Reconnaissance & Scanning",
        description="NFS mount & share enumeration",
        phase=PipelinePhase.PORT_AND_SERVICE_ENUM, target_type=TargetType.HOST,
        risk_level=RiskLevel.PASSIVE, binary_name="showmount",
        command_args=["showmount", "-e", "{host}"],
        version_args=["--version"],
        input_requirements=["hostname_or_ip", "open_port_111_or_2049"],
        dependencies=["PORT_AND_SERVICE_ENUM:nmap"],
        applicability_conditions={"requires_ports": [111, 2049]},
        requires_ports=(111, 2049),
        output_format="text",
        owasp_categories=["A01"],
    ),
    ToolDefinition(
        name="autorecon", display_name="AutoRecon", category="Network Reconnaissance & Scanning",
        description="Comprehensive automated recon",
        phase=PipelinePhase.PORT_AND_SERVICE_ENUM, target_type=TargetType.HOST,
        risk_level=RiskLevel.LOW, binary_name="autorecon",
        command_args=["autorecon", "--disable-keyboard-control", "{host}"],
        version_args=["--version"],
        input_requirements=["hostname_or_ip"],
        enabled=False,
        skip_reason="Multi-tool wrapper redundant inside Phase-based V2 orchestrator (each component tool runs individually).",
    ),

    # ---------- Phase 5: Technology Identification ----------
    ToolDefinition(
        name="httpx", display_name="HTTPX", category="Web Application Security",
        description="Fast HTTP probing & tech detection",
        phase=PipelinePhase.TECHNOLOGY_IDENTIFICATION, target_type=TargetType.URL,
        risk_level=RiskLevel.PASSIVE, binary_name="httpx",
        command_args=["httpx", "-u", "{url}", "-duc", "-tech-detect", "-status-code", "-title", "-web-server", "-cdn", "-json", "-silent"],
        version_args=["-version"],
        input_requirements=["http_or_https_url"], dependencies=["PORT_AND_SERVICE_ENUM"],
        applicability_conditions={"requires_web": True},
        output_format="jsonl",
        owasp_categories=["A02"],
    ),
    ToolDefinition(
        name="whatweb", display_name="WhatWeb", category="Web Application Security",
        description="Web technology fingerprinter",
        phase=PipelinePhase.TECHNOLOGY_IDENTIFICATION, target_type=TargetType.URL,
        risk_level=RiskLevel.PASSIVE, binary_name="whatweb",
        command_args=["whatweb", "-a", "3", "--log-json=-", "-q", "{url}"],
        version_args=["--version"],
        input_requirements=["http_or_https_url"], dependencies=["PORT_AND_SERVICE_ENUM"],
        applicability_conditions={"requires_web": True},
        output_format="json",
        owasp_categories=["A02", "A03"],
    ),
    ToolDefinition(
        name="wafw00f", display_name="Wafw00f", category="Web Application Security",
        description="WAF detector",
        phase=PipelinePhase.TECHNOLOGY_IDENTIFICATION, target_type=TargetType.URL,
        risk_level=RiskLevel.PASSIVE, binary_name="wafw00f",
        command_args=["wafw00f", "{url}", "-v", "-f", "json", "-o", "-"],
        version_args=["--version"],
        input_requirements=["http_or_https_url"], dependencies=["PORT_AND_SERVICE_ENUM"],
        applicability_conditions={"requires_web": True},
        output_format="json",
        owasp_categories=["A02"],
    ),

    # ---------- Phase 6: Web Content Enumeration ----------
    ToolDefinition(
        name="gobuster", display_name="Gobuster", category="Web Application Security",
        description="Directory/file brute-forcer",
        phase=PipelinePhase.WEB_CONTENT_ENUMERATION, target_type=TargetType.URL,
        risk_level=RiskLevel.LOW, binary_name="gobuster",
        command_args=["gobuster", "dir", "-u", "{url}", "-w", "/usr/share/wordlists/dirb/common.txt", "-t", "25", "-k", "--no-error", "--np"],
        version_args=["version"],
        input_requirements=["http_or_https_url"], dependencies=["TECHNOLOGY_IDENTIFICATION"],
        applicability_conditions={"requires_web": True},
        output_format="text",
        owasp_categories=["A01"],
    ),
    ToolDefinition(
        name="feroxbuster", display_name="Feroxbuster", category="Web Application Security",
        description="Recursive content discovery",
        phase=PipelinePhase.WEB_CONTENT_ENUMERATION, target_type=TargetType.URL,
        risk_level=RiskLevel.LOW, binary_name="feroxbuster",
        command_args=["feroxbuster", "-u", "{url}", "-w", "/usr/share/wordlists/dirb/common.txt", "-t", "25", "-d", "2", "-k", "--smart", "--no-state", "--json"],
        version_args=["--version"],
        input_requirements=["http_or_https_url"], dependencies=["TECHNOLOGY_IDENTIFICATION"],
        applicability_conditions={"requires_web": True},
        output_format="jsonl",
        owasp_categories=["A01"],
    ),
    ToolDefinition(
        name="ffuf", display_name="FFUF", category="Web Application Security",
        description="Fast web fuzzer",
        phase=PipelinePhase.WEB_CONTENT_ENUMERATION, target_type=TargetType.URL,
        risk_level=RiskLevel.LOW, binary_name="ffuf",
        command_args=["ffuf", "-u", "{url}/FUZZ", "-w", "/usr/share/wordlists/dirb/common.txt", "-mc", "200,204,301,302,307,401,403", "-t", "25", "-s"],
        version_args=["-V"],
        input_requirements=["http_or_https_url"], dependencies=["TECHNOLOGY_IDENTIFICATION"],
        applicability_conditions={"requires_web": True},
        output_format="text",
        owasp_categories=["A01"], argv_builder=_argv_ffuf,
    ),
    ToolDefinition(
        name="dirsearch", display_name="Dirsearch", category="Web Application Security",
        description="Advanced directory discovery",
        phase=PipelinePhase.WEB_CONTENT_ENUMERATION, target_type=TargetType.URL,
        risk_level=RiskLevel.LOW, binary_name="dirsearch",
        command_args=["dirsearch", "-u", "{url}", "--no-color", "-q", "-t", "25"],
        version_args=["--version"],
        input_requirements=["http_or_https_url"], dependencies=["TECHNOLOGY_IDENTIFICATION"],
        applicability_conditions={"requires_web": True},
        output_format="text",
        owasp_categories=["A01"],
    ),
    ToolDefinition(
        name="katana", display_name="Katana", category="Web Application Security",
        description="Next-generation crawling",
        phase=PipelinePhase.WEB_CONTENT_ENUMERATION, target_type=TargetType.URL,
        risk_level=RiskLevel.PASSIVE, binary_name="katana",
        command_args=["katana", "-u", "{url}", "-duc", "-jc", "-d", "2", "-ef", "woff,css,png,svg,jpg,woff2,jpeg,gif", "-jsonl", "-silent"],
        version_args=["-version"],
        input_requirements=["http_or_https_url"], dependencies=["TECHNOLOGY_IDENTIFICATION"],
        applicability_conditions={"requires_web": True},
        output_format="jsonl",
        owasp_categories=["A01"],
    ),
    ToolDefinition(
        name="gospider", display_name="Gospider", category="Web Application Security",
        description="Fast web spidering & link discovery",
        phase=PipelinePhase.WEB_CONTENT_ENUMERATION, target_type=TargetType.URL,
        risk_level=RiskLevel.PASSIVE, binary_name="gospider",
        command_args=["gospider", "-s", "{url}", "-d", "2", "-t", "10", "-c", "5", "--js", "--sitemap", "--robots", "--json"],
        version_args=["--version"],
        input_requirements=["http_or_https_url"], dependencies=["TECHNOLOGY_IDENTIFICATION"],
        applicability_conditions={"requires_web": True},
        output_format="jsonl",
        owasp_categories=["A01"],
    ),

    # ---------- Phase 7: Security Misconfiguration Assessment ----------
    ToolDefinition(
        name="nikto", display_name="Nikto", category="Web Application Security",
        description="Web server vulnerability scanner",
        phase=PipelinePhase.SECURITY_MISCONFIG_ASSESSMENT, target_type=TargetType.URL,
        risk_level=RiskLevel.MEDIUM, binary_name="nikto",
        command_args=["nikto", "-h", "{url}", "-Tuning", "123bde"],
        version_args=["-Version"],
        input_requirements=["http_or_https_url"], dependencies=["TECHNOLOGY_IDENTIFICATION", "WEB_CONTENT_ENUMERATION"],
        applicability_conditions={"requires_web": True},
        output_format="text",
        owasp_categories=["A01", "A02", "A05", "A07", "A10"],
    ),
    # Tool ID: 77 — XSRFProbe (Official Kali APT package)
    ToolDefinition(
        name="xsrfprobe",
        display_name="XSRFProbe — CSRF/XSRF Security Assessment",
        category="Web Application Security / CSRF Testing",
        description="Prime Cross Site Request Forgery (CSRF/XSRF) Audit and Exploitation Toolkit",
        phase=PipelinePhase.SECURITY_MISCONFIG_ASSESSMENT,
        target_type=TargetType.URL,
        risk_level=RiskLevel.MEDIUM,
        binary_name="xsrfprobe",
        command_args=[
            "xsrfprobe", "-u", "{url}",
            "--crawl", "--max-urls", "200", "--max-depth", "5",
            "--crawl-timeout", "600", "--delay", "1", "--json", "-vv", "-o", "/tmp/xsrfprobe_out",
        ],
        version_args=["--version"],
        input_requirements=["http_or_https_url", "explicit_authorization"],
        dependencies=["TECHNOLOGY_IDENTIFICATION", "WEB_CONTENT_ENUMERATION"],
        applicability_conditions={"requires_web": True, "requires_intrusive_auth": True},
        requires_intrusive_auth=True,
        output_format="json",
        owasp_categories=["A01", "A02", "A07"],
    ),

    # ---------- Phase 8: Vulnerability Detection ----------
    ToolDefinition(
        name="nuclei", display_name="Nuclei", category="Web Application Security",
        description="Template-based vulnerability scanner",
        phase=PipelinePhase.VULNERABILITY_DETECTION, target_type=TargetType.URL,
        risk_level=RiskLevel.MEDIUM, binary_name="nuclei",
        command_args=["nuclei", "-u", "{url}", "-duc", "-severity", "critical,high,medium,low", "-jsonl", "-silent", "-rl", "50", "-c", "20"],
        version_args=["-version"],
        input_requirements=["http_or_https_url"], dependencies=["TECHNOLOGY_IDENTIFICATION", "WEB_CONTENT_ENUMERATION"],
        applicability_conditions={"requires_web": True},
        output_format="jsonl",
        owasp_categories=["A01", "A02", "A03", "A05", "A06", "A08"],
    ),
    ToolDefinition(
        name="wpscan", display_name="WPScan", category="Web Application Security",
        description="WordPress security scanner",
        phase=PipelinePhase.VULNERABILITY_DETECTION, target_type=TargetType.URL,
        risk_level=RiskLevel.MEDIUM, binary_name="wpscan",
        command_args=["wpscan", "--url", "{url}", "--no-banner", "--format", "json", "--enumerate", "vp,u", "--random-user-agent"],
        version_args=["--version"],
        input_requirements=["http_or_https_url", "wordpress_detected"], dependencies=["TECHNOLOGY_IDENTIFICATION"],
        applicability_conditions={"requires_web": True, "requires_tech": "wordpress"},
        requires_tech="wordpress",
        output_format="json",
        owasp_categories=["A03", "A05", "A07"],
    ),
    ToolDefinition(
        name="jaeles", display_name="Jaeles", category="Web Application Security",
        description="Signature-based web vulnerability scanner",
        phase=PipelinePhase.VULNERABILITY_DETECTION, target_type=TargetType.URL,
        risk_level=RiskLevel.MEDIUM, binary_name="jaeles",
        command_args=["jaeles", "scan", "-s", "/root/.jaeles/base-signatures/probe", "-c", "15", "-u", "{url}"],
        version_args=["version"],
        input_requirements=["http_or_https_url"], dependencies=["TECHNOLOGY_IDENTIFICATION"],
        applicability_conditions={"requires_web": True},
        output_format="text",
        owasp_categories=["A03", "A05"],
    ),

    # ---------- Phase 9: Injection Assessment ----------
    ToolDefinition(
        name="sqlmap", display_name="SQLMap", category="Web Application Security",
        description="Automated SQL injection tool",
        phase=PipelinePhase.INJECTION_ASSESSMENT, target_type=TargetType.URL,
        risk_level=RiskLevel.HIGH, binary_name="sqlmap",
        command_args=["sqlmap", "-u", "{url}", "--batch", "--crawl=2", "--level=2", "--risk=1", "--threads=4", "--random-agent"],
        version_args=["--version"],
        input_requirements=["http_or_https_url", "explicit_authorization"],
        dependencies=["WEB_CONTENT_ENUMERATION"],
        applicability_conditions={"requires_web": True, "requires_intrusive_auth": True},
        requires_intrusive_auth=True,
        output_format="text",
        owasp_categories=["A05"], argv_builder=_argv_sqlmap,
    ),
    ToolDefinition(
        name="dalfox", display_name="Dalfox", category="Web Application Security",
        description="Advanced XSS vulnerability scanner",
        phase=PipelinePhase.INJECTION_ASSESSMENT, target_type=TargetType.URL,
        risk_level=RiskLevel.MEDIUM, binary_name="dalfox",
        command_args=["dalfox", "url", "{url}", "--silence", "--format", "json", "--mining-dom"],
        version_args=["version"],
        input_requirements=["http_or_https_url", "explicit_authorization"],
        dependencies=["WEB_CONTENT_ENUMERATION"],
        applicability_conditions={"requires_web": True, "requires_intrusive_auth": True},
        requires_intrusive_auth=True,
        output_format="json",
        owasp_categories=["A05"], argv_builder=_argv_dalfox,
    ),
    ToolDefinition(
        name="commix", display_name="Commix", category="Web Application Security",
        description="Command injection vulnerability scanner",
        phase=PipelinePhase.INJECTION_ASSESSMENT, target_type=TargetType.URL,
        risk_level=RiskLevel.HIGH, binary_name="/usr/bin/commix",
        command_args=["/usr/bin/commix", "--url={url}", "--crawl=2", "--batch", "--level=1"],
        version_args=["--version"],
        input_requirements=["http_or_https_url", "explicit_authorization"],
        dependencies=["WEB_CONTENT_ENUMERATION"],
        applicability_conditions={"requires_web": True, "requires_intrusive_auth": True},
        requires_intrusive_auth=True,
        output_format="text",
        owasp_categories=["A05"], argv_builder=_argv_commix,
    ),
    ToolDefinition(
        name="nosqlmap", display_name="NoSQLMap", category="Web Application Security",
        description="Automated NoSQL injection & database exploitation",
        phase=PipelinePhase.INJECTION_ASSESSMENT, target_type=TargetType.URL,
        risk_level=RiskLevel.HIGH, binary_name="nosqlmap",
        command_args=["nosqlmap", "--victim", "{host}", "--webPort", "{port}"],
        version_args=["--help"],
        input_requirements=["http_or_https_url", "explicit_authorization"],
        dependencies=["WEB_CONTENT_ENUMERATION"],
        applicability_conditions={"requires_web": True, "requires_intrusive_auth": True},
        requires_intrusive_auth=True,
        output_format="text",
        owasp_categories=["A05"], argv_builder=_argv_nosqlmap,
    ),

    # ---------- Phase 10: Authentication Assessment ----------
    ToolDefinition(
        name="enum4linux-ng", display_name="Enum4linux-ng", category="Network Reconnaissance & Scanning",
        description="Advanced SMB enumeration",
        phase=PipelinePhase.AUTHENTICATION_ASSESSMENT, target_type=TargetType.HOST,
        risk_level=RiskLevel.LOW, binary_name="enum4linux-ng",
        command_args=["enum4linux-ng", "-A", "{host}"],
        version_args=["--help"],
        input_requirements=["hostname_or_ip", "open_port_139_or_445"],
        dependencies=["PORT_AND_SERVICE_ENUM:nmap"],
        applicability_conditions={"requires_ports": [139, 445]},
        requires_ports=(139, 445),
        output_format="text",
        owasp_categories=["A01", "A07"],
    ),
    ToolDefinition(
        name="crackmapexec", display_name="CrackMapExec / NetExec", category="Authentication & Password Security",
        description="Network service enumeration (NetExec)",
        phase=PipelinePhase.AUTHENTICATION_ASSESSMENT, target_type=TargetType.HOST,
        risk_level=RiskLevel.LOW, binary_name="nxc",
        command_args=["nxc", "smb", "{host}", "--shares"],
        version_args=["--version"],
        input_requirements=["hostname_or_ip", "open_port_139_or_445"],
        dependencies=["PORT_AND_SERVICE_ENUM:nmap"],
        applicability_conditions={"requires_ports": [139, 445]},
        requires_ports=(139, 445),
        output_format="text",
        owasp_categories=["A01", "A07"],
    ),
    ToolDefinition(
        name="smbmap", display_name="SMBMap", category="Authentication & Password Security",
        description="SMB share enumeration",
        phase=PipelinePhase.AUTHENTICATION_ASSESSMENT, target_type=TargetType.HOST,
        risk_level=RiskLevel.PASSIVE, binary_name="smbmap",
        command_args=["smbmap", "-H", "{host}", "-u", "", "-p", ""],
        version_args=["--help"],
        input_requirements=["hostname_or_ip", "open_port_139_or_445"],
        dependencies=["PORT_AND_SERVICE_ENUM:nmap"],
        applicability_conditions={"requires_ports": [139, 445]},
        requires_ports=(139, 445),
        output_format="text",
        owasp_categories=["A01"],
    ),
    ToolDefinition(
        name="jwt-tool", display_name="JWT Tool", category="Web Application Security",
        description="JSON Web Token testing",
        phase=PipelinePhase.AUTHENTICATION_ASSESSMENT, target_type=TargetType.JWT_TOKEN,
        risk_level=RiskLevel.MEDIUM, binary_name="jwt_tool",
        command_args=["jwt_tool", "{jwt}", "-M", "at", "-np"],
        version_args=["--help"],
        input_requirements=["jwt_token"],
        dependencies=["TECHNOLOGY_IDENTIFICATION"],
        applicability_conditions={"requires_jwt_token": True},
        output_format="text",
        owasp_categories=["A04", "A07"],
    ),
    ToolDefinition(
        name="hydra", display_name="Hydra", category="Authentication & Password Security",
        description="Network login cracker",
        phase=PipelinePhase.AUTHENTICATION_ASSESSMENT, target_type=TargetType.HOST,
        risk_level=RiskLevel.DESTRUCTIVE, binary_name="hydra",
        version_args=["-h"],
        input_requirements=["service", "username_wordlist", "password_wordlist"],
        enabled=False,
        skip_reason="Destructive credential brute-force requires explicit service, username/password wordlists, and brute-force approval.",
        owasp_categories=["A07"],
    ),
    ToolDefinition(
        name="medusa", display_name="Medusa", category="Authentication & Password Security",
        description="Parallel login brute-forcer",
        phase=PipelinePhase.AUTHENTICATION_ASSESSMENT, target_type=TargetType.HOST,
        risk_level=RiskLevel.DESTRUCTIVE, binary_name="medusa",
        version_args=["-V"],
        input_requirements=["service", "username_wordlist", "password_wordlist"],
        enabled=False,
        skip_reason="Destructive credential brute-force requires explicit service module and credential lists.",
        owasp_categories=["A07"],
    ),
    ToolDefinition(
        name="patator", display_name="Patator", category="Authentication & Password Security",
        description="Multi-purpose brute-forcer",
        phase=PipelinePhase.AUTHENTICATION_ASSESSMENT, target_type=TargetType.HOST,
        risk_level=RiskLevel.DESTRUCTIVE, binary_name="patator",
        version_args=["--version"],
        input_requirements=["module", "credential_files"],
        enabled=False,
        skip_reason="Destructive credential brute-force requires explicit protocol module and credential lists.",
        owasp_categories=["A07"],
    ),
    ToolDefinition(
        name="evil-winrm", display_name="Evil-WinRM", category="Authentication & Password Security",
        description="Windows Remote Management shell",
        phase=PipelinePhase.AUTHENTICATION_ASSESSMENT, target_type=TargetType.HOST,
        risk_level=RiskLevel.DESTRUCTIVE, binary_name="evil-winrm",
        version_args=["-h"],
        input_requirements=["valid_winrm_credentials", "open_port_5985_5986"],
        enabled=False,
        skip_reason="Requires valid interactive WinRM credentials and open WinRM port (5985/5986).",
        owasp_categories=["A07"],
    ),
    ToolDefinition(
        name="john", display_name="John the Ripper", category="Authentication & Password Security",
        description="John the Ripper password cracker",
        phase=PipelinePhase.AUTHENTICATION_ASSESSMENT, target_type=TargetType.LOCAL_FILE,
        risk_level=RiskLevel.HIGH, binary_name="john",
        version_args=["--version"],
        input_requirements=["local_hash_file"],
        enabled=False,
        skip_reason="Requires a local password hash file; not applicable to remote URL/IP targets.",
        owasp_categories=["A07"],
    ),
    ToolDefinition(
        name="hashcat", display_name="Hashcat", category="Authentication & Password Security",
        description="GPU-accelerated password recovery",
        phase=PipelinePhase.AUTHENTICATION_ASSESSMENT, target_type=TargetType.LOCAL_FILE,
        risk_level=RiskLevel.HIGH, binary_name="hashcat",
        version_args=["--version"],
        input_requirements=["local_hash_file"],
        enabled=False,
        skip_reason="Requires a local password hash file; not applicable to remote URL/IP targets.",
        owasp_categories=["A07"],
    ),
    ToolDefinition(
        name="hash-identifier", display_name="Hash Identifier", category="Authentication & Password Security",
        description="Hash type identification",
        phase=PipelinePhase.AUTHENTICATION_ASSESSMENT, target_type=TargetType.HASH_STRING,
        risk_level=RiskLevel.PASSIVE, binary_name="hashid",
        version_args=["--version"],
        input_requirements=["hash_string"],
        enabled=False,
        skip_reason="Requires an extracted hash string input; not applicable to URL/IP targets.",
    ),

    # ---------- Phase 11: Cryptographic Assessment ----------
    ToolDefinition(
        name="testssl.sh", display_name="testssl.sh", category="Web Application Security",
        description="SSL/TLS cipher, protocol & vulnerability auditor",
        phase=PipelinePhase.CRYPTOGRAPHIC_ASSESSMENT, target_type=TargetType.URL,
        risk_level=RiskLevel.PASSIVE, binary_name="testssl",
        command_args=["testssl", "--color", "0", "--warnings", "off", "--quiet", "--vulnerable", "--headers", "{url}"],
        version_args=["--version"],
        input_requirements=["tls_enabled_endpoint"], dependencies=["PORT_AND_SERVICE_ENUM"],
        applicability_conditions={"requires_tls": True},
        requires_scheme="https",
        output_format="text",
        owasp_categories=["A02", "A04"], argv_builder=_argv_testssl,
    ),

    # ---------- Phase 12: Specialized, OSINT, Cloud, Binary, Forensics Assessment ----------
    ToolDefinition(
        name="arjun", display_name="Arjun", category="Web Application Security",
        description="HTTP parameter discovery",
        phase=PipelinePhase.SPECIALIZED_ASSESSMENT, target_type=TargetType.URL,
        risk_level=RiskLevel.LOW, binary_name="arjun",
        command_args=["arjun", "-u", "{url}", "-m", "GET", "--stable"],
        version_args=["--version"],
        input_requirements=["http_or_https_url"], dependencies=["TECHNOLOGY_IDENTIFICATION"],
        applicability_conditions={"requires_web": True},
        output_format="text",
        owasp_categories=["A06"],
    ),
    ToolDefinition(
        name="zap-cli", display_name="OWASP ZAP", category="Web Application Security",
        description="OWASP ZAP automated quick scan",
        phase=PipelinePhase.SPECIALIZED_ASSESSMENT, target_type=TargetType.URL,
        risk_level=RiskLevel.MEDIUM, binary_name="zaproxy",
        command_args=["zaproxy", "-cmd", "-quickurl", "{url}", "-quickprogress"],
        version_args=["-version"],
        input_requirements=["http_or_https_url"], dependencies=["TECHNOLOGY_IDENTIFICATION"],
        applicability_conditions={"requires_web": True},
        output_format="text",
        owasp_categories=["A01", "A02", "A03", "A05", "A07", "A10"],
    ),
    ToolDefinition(
        name="waybackurls", display_name="WaybackURLs", category="Bug Bounty & OSINT Arsenal",
        description="Historical URL discovery",
        phase=PipelinePhase.SPECIALIZED_ASSESSMENT, target_type=TargetType.DOMAIN,
        risk_level=RiskLevel.PASSIVE, binary_name="waybackurls",
        command_args=["waybackurls"],
        version_args=["-h"],
        input_requirements=["public_domain"], dependencies=["TARGET_VALIDATION"],
        applicability_conditions={"target_type": "domain", "requires_public_target": True},
        output_format="text",
        argv_builder=_argv_waybackurls,
    ),
    ToolDefinition(
        name="gau", display_name="GAU", category="Bug Bounty & OSINT Arsenal",
        description="Get All URLs from multiple sources",
        phase=PipelinePhase.SPECIALIZED_ASSESSMENT, target_type=TargetType.DOMAIN,
        risk_level=RiskLevel.PASSIVE, binary_name="gau",
        command_args=["gau", "{host}", "--threads", "3", "--subs"],
        version_args=["--version"],
        input_requirements=["public_domain"], dependencies=["TARGET_VALIDATION"],
        applicability_conditions={"target_type": "domain", "requires_public_target": True},
        output_format="text",
    ),
    ToolDefinition(
        name="searchsploit", display_name="SearchSploit", category="Bug Bounty & OSINT Arsenal",
        description="Exploit-DB CVE & vulnerability advisory lookup",
        phase=PipelinePhase.SPECIALIZED_ASSESSMENT, target_type=TargetType.HOST,
        risk_level=RiskLevel.PASSIVE, binary_name="searchsploit",
        command_args=["searchsploit", "--disable-colour", "--json", "{service_keyword}"],
        version_args=["--help"],
        input_requirements=["discovered_service_or_software"],
        dependencies=["TECHNOLOGY_IDENTIFICATION"],
        applicability_conditions={"requires_service_keyword": True},
        output_format="json",
        owasp_categories=["A03"],
    ),
    ToolDefinition(
        name="msfconsole", display_name="Metasploit", category="Bug Bounty & OSINT Arsenal",
        description="Metasploit Framework module & CVE advisory search",
        phase=PipelinePhase.SPECIALIZED_ASSESSMENT, target_type=TargetType.HOST,
        risk_level=RiskLevel.PASSIVE, binary_name="msfconsole",
        command_args=["msfconsole", "-q", "-x", "version; search {service_keyword}; exit"],
        version_args=["--version"],
        input_requirements=["discovered_service_or_software"],
        dependencies=["TECHNOLOGY_IDENTIFICATION"],
        applicability_conditions={"requires_service_keyword": True},
        output_format="text",
        owasp_categories=["A03"], argv_builder=_argv_msfconsole,
    ),
    ToolDefinition(
        name="spiderfoot", display_name="SpiderFoot", category="Bug Bounty & OSINT Arsenal",
        description="OSINT automation scan",
        phase=PipelinePhase.SPECIALIZED_ASSESSMENT, target_type=TargetType.DOMAIN,
        risk_level=RiskLevel.PASSIVE, binary_name="spiderfoot",
        command_args=["spiderfoot", "-s", "{host}", "-t", "DOMAIN_NAME,IP_ADDRESS", "-m", "sfp_dnsresolve,sfp_whois", "-o", "csv", "-q"],
        version_args=["--help"],
        input_requirements=["public_domain"], dependencies=["TARGET_VALIDATION"],
        applicability_conditions={"target_type": "domain", "requires_public_target": True},
        output_format="csv",
    ),
    ToolDefinition(
        name="shodan", display_name="Shodan", category="Bug Bounty & OSINT Arsenal",
        description="Internet-connected device search",
        phase=PipelinePhase.SPECIALIZED_ASSESSMENT, target_type=TargetType.HOST,
        risk_level=RiskLevel.PASSIVE, binary_name="shodan",
        command_args=["shodan", "domain", "{host}"],
        version_args=["version"],
        input_requirements=["public_domain_or_ip", "shodan_api_key"],
        dependencies=["TARGET_VALIDATION"],
        applicability_conditions={"requires_public_target": True, "requires_api_key": "shodan"},
        output_format="text",
        owasp_categories=["A01", "A02"],
    ),
    ToolDefinition(
        name="censys", display_name="Censys", category="Bug Bounty & OSINT Arsenal",
        description="Internet asset discovery",
        phase=PipelinePhase.SPECIALIZED_ASSESSMENT, target_type=TargetType.HOST,
        risk_level=RiskLevel.PASSIVE, binary_name="censys",
        command_args=["censys", "view", "{host}"],
        version_args=["--version"],
        input_requirements=["public_domain_or_ip", "censys_api_key"],
        dependencies=["TARGET_VALIDATION"],
        applicability_conditions={"requires_public_target": True, "requires_api_key": "censys"},
        output_format="text",
    ),
    ToolDefinition(
        name="subjack", display_name="Subjack", category="Bug Bounty & OSINT Arsenal",
        description="Subdomain takeover checker",
        phase=PipelinePhase.SPECIALIZED_ASSESSMENT, target_type=TargetType.DOMAIN,
        risk_level=RiskLevel.PASSIVE, binary_name="subjack",
        command_args=["subjack", "-w", "/tmp/v2_subdomains.txt", "-t", "50", "-timeout", "15", "-ssl"],
        version_args=["-h"],
        input_requirements=["discovered_subdomains_file"],
        dependencies=["SUBDOMAIN_DISCOVERY"],
        applicability_conditions={"requires_subdomains": True},
        output_format="text",
        owasp_categories=["A01"],
    ),
    ToolDefinition(
        name="trufflehog", display_name="TruffleHog", category="Bug Bounty & OSINT Arsenal",
        description="Git/filesystem secret scanning",
        phase=PipelinePhase.SPECIALIZED_ASSESSMENT, target_type=TargetType.REPOSITORY,
        risk_level=RiskLevel.PASSIVE, binary_name="trufflehog",
        command_args=["trufflehog", "git", "{url}", "--json"],
        version_args=["--version"],
        input_requirements=["git_repository_url"],
        dependencies=["TARGET_VALIDATION"],
        applicability_conditions={"requires_git_repo": True},
        output_format="jsonl",
        owasp_categories=["A08"],
    ),
    ToolDefinition(
        name="trivy", display_name="Trivy", category="Cloud & Container Security",
        description="Container/repo/fs vulnerability scanner",
        phase=PipelinePhase.SPECIALIZED_ASSESSMENT, target_type=TargetType.CONTAINER,
        risk_level=RiskLevel.PASSIVE, binary_name="trivy",
        command_args=["trivy", "repo", "--severity", "HIGH,CRITICAL", "--format", "json", "{url}"],
        version_args=["--version"],
        input_requirements=["container_image_or_git_repo"],
        dependencies=["TARGET_VALIDATION"],
        applicability_conditions={"requires_container_or_repo": True},
        output_format="json",
        owasp_categories=["A03"],
    ),
    ToolDefinition(
        name="sherlock", display_name="Sherlock", category="Bug Bounty & OSINT Arsenal",
        description="Username investigation across social networks",
        phase=PipelinePhase.SPECIALIZED_ASSESSMENT, target_type=TargetType.USERNAME,
        risk_level=RiskLevel.PASSIVE, binary_name="sherlock",
        version_args=["--version"],
        input_requirements=["username"],
        enabled=False,
        skip_reason="Requires a target social username rather than a web URL, domain, or IP.",
    ),
    ToolDefinition(
        name="kube-hunter", display_name="Kube-hunter", category="Cloud & Container Security",
        description="Kubernetes penetration testing",
        phase=PipelinePhase.SPECIALIZED_ASSESSMENT, target_type=TargetType.HOST,
        risk_level=RiskLevel.MEDIUM, binary_name="kube-hunter",
        command_args=["kube-hunter", "--remote", "{host}"],
        version_args=["--help"],
        input_requirements=["kubernetes_cluster_port"],
        dependencies=["PORT_AND_SERVICE_ENUM:nmap"],
        applicability_conditions={"requires_ports": [6443, 10250]},
        requires_ports=(6443, 10250),
        output_format="text",
    ),
    ToolDefinition(
        name="prowler", display_name="Prowler", category="Cloud & Container Security",
        description="AWS/Azure/GCP security assessment",
        phase=PipelinePhase.SPECIALIZED_ASSESSMENT, target_type=TargetType.CONTAINER,
        risk_level=RiskLevel.PASSIVE, binary_name="prowler",
        version_args=["-v"],
        input_requirements=["cloud_iam_credentials"],
        enabled=False,
        skip_reason="Requires authenticated cloud provider IAM credentials (AWS/Azure/GCP).",
    ),
    ToolDefinition(
        name="scout-suite", display_name="Scout Suite", category="Cloud & Container Security",
        description="Multi-cloud security auditing",
        phase=PipelinePhase.SPECIALIZED_ASSESSMENT, target_type=TargetType.CONTAINER,
        risk_level=RiskLevel.PASSIVE, binary_name="scout",
        version_args=["--version"],
        input_requirements=["cloud_iam_credentials"],
        enabled=False,
        skip_reason="Requires authenticated cloud provider IAM credentials.",
    ),
    ToolDefinition(
        name="kube-bench", display_name="Kube-bench", category="Cloud & Container Security",
        description="CIS Kubernetes benchmark checker",
        phase=PipelinePhase.SPECIALIZED_ASSESSMENT, target_type=TargetType.LOCAL_FILE,
        risk_level=RiskLevel.PASSIVE, binary_name="kube-bench",
        version_args=["version"],
        input_requirements=["local_k8s_node"],
        enabled=False,
        skip_reason="Requires execution directly on a Kubernetes control-plane or worker node.",
    ),
    ToolDefinition(
        name="docker-bench-security", display_name="Docker Bench", category="Cloud & Container Security",
        description="Docker security assessment",
        phase=PipelinePhase.SPECIALIZED_ASSESSMENT, target_type=TargetType.LOCAL_FILE,
        risk_level=RiskLevel.PASSIVE, binary_name="docker-bench-security",
        version_args=["-h"],
        input_requirements=["local_docker_daemon"],
        enabled=False,
        skip_reason="Audits local host Docker daemon CIS benchmark, not remote target applications.",
    ),
    ToolDefinition(
        name="checkov", display_name="Checkov", category="Cloud & Container Security",
        description="Infrastructure as code security",
        phase=PipelinePhase.SPECIALIZED_ASSESSMENT, target_type=TargetType.LOCAL_FILE,
        risk_level=RiskLevel.PASSIVE, binary_name="checkov",
        version_args=["--version"],
        input_requirements=["local_iac_directory"],
        enabled=False,
        skip_reason="Requires a local Infrastructure-as-Code repository directory.",
    ),

    # ---------- Binary Analysis & Reverse Engineering ----------
    ToolDefinition(
        name="gdb", display_name="GDB", category="Binary Analysis & Reverse Engineering",
        description="GNU Debugger", phase=PipelinePhase.SPECIALIZED_ASSESSMENT,
        target_type=TargetType.LOCAL_FILE, risk_level=RiskLevel.PASSIVE, binary_name="gdb",
        version_args=["--version"], input_requirements=["local_elf_binary"],
        enabled=False, skip_reason="Requires a local ELF binary file; inapplicable to remote web/network targets.",
    ),
    ToolDefinition(
        name="radare2", display_name="Radare2", category="Binary Analysis & Reverse Engineering",
        description="Advanced reverse engineering framework", phase=PipelinePhase.SPECIALIZED_ASSESSMENT,
        target_type=TargetType.LOCAL_FILE, risk_level=RiskLevel.PASSIVE, binary_name="r2",
        version_args=["-v"], input_requirements=["local_binary"],
        enabled=False, skip_reason="Requires a local binary file; inapplicable to remote web/network targets.",
    ),
    ToolDefinition(
        name="ghidra", display_name="Ghidra", category="Binary Analysis & Reverse Engineering",
        description="NSA reverse engineering suite (headless)", phase=PipelinePhase.SPECIALIZED_ASSESSMENT,
        target_type=TargetType.LOCAL_FILE, risk_level=RiskLevel.PASSIVE, binary_name="analyzeHeadless",
        version_args=["--help"], input_requirements=["local_binary"],
        enabled=False, skip_reason="Requires a local binary file; inapplicable to remote web/network targets.",
    ),
    ToolDefinition(
        name="binwalk", display_name="Binwalk", category="Binary Analysis & Reverse Engineering",
        description="Firmware analysis and extraction", phase=PipelinePhase.SPECIALIZED_ASSESSMENT,
        target_type=TargetType.LOCAL_FILE, risk_level=RiskLevel.PASSIVE, binary_name="binwalk",
        version_args=["--help"], input_requirements=["local_firmware_or_binary"],
        enabled=False, skip_reason="Requires a local firmware image or binary file.",
    ),
    ToolDefinition(
        name="checksec", display_name="Checksec", category="Binary Analysis & Reverse Engineering",
        description="Binary security property checker", phase=PipelinePhase.SPECIALIZED_ASSESSMENT,
        target_type=TargetType.LOCAL_FILE, risk_level=RiskLevel.PASSIVE, binary_name="pwn",
        version_args=["version"], input_requirements=["local_binary"],
        enabled=False, skip_reason="Requires a local compiled binary to inspect ELF mitigations.",
    ),
    ToolDefinition(
        name="strings", display_name="Strings", category="Binary Analysis & Reverse Engineering",
        description="Extract printable strings", phase=PipelinePhase.SPECIALIZED_ASSESSMENT,
        target_type=TargetType.LOCAL_FILE, risk_level=RiskLevel.PASSIVE, binary_name="strings",
        version_args=["--version"], input_requirements=["local_binary"],
        enabled=False, skip_reason="Requires a local binary or artifact file.",
    ),
    ToolDefinition(
        name="objdump", display_name="Objdump", category="Binary Analysis & Reverse Engineering",
        description="Display object file information", phase=PipelinePhase.SPECIALIZED_ASSESSMENT,
        target_type=TargetType.LOCAL_FILE, risk_level=RiskLevel.PASSIVE, binary_name="objdump",
        version_args=["--version"], input_requirements=["local_object_file"],
        enabled=False, skip_reason="Requires a local ELF/object file.",
    ),
    ToolDefinition(
        name="ROPgadget", display_name="ROPgadget", category="Binary Analysis & Reverse Engineering",
        description="ROP/JOP gadget finder", phase=PipelinePhase.SPECIALIZED_ASSESSMENT,
        target_type=TargetType.LOCAL_FILE, risk_level=RiskLevel.PASSIVE, binary_name="ROPgadget",
        version_args=["--version"], input_requirements=["local_binary"],
        enabled=False, skip_reason="Requires a local compiled binary file.",
    ),
    ToolDefinition(
        name="pwntools", display_name="Pwntools", category="Binary Analysis & Reverse Engineering",
        description="CTF framework and exploit library", phase=PipelinePhase.SPECIALIZED_ASSESSMENT,
        target_type=TargetType.LOCAL_FILE, risk_level=RiskLevel.PASSIVE, binary_name="pwn",
        version_args=["version"], input_requirements=["local_binary"],
        enabled=False, skip_reason="Requires a local compiled binary or exploit script.",
    ),

    # ---------- CTF & Forensics ----------
    ToolDefinition(
        name="volatility", display_name="Volatility", category="CTF & Forensics",
        description="Memory forensics framework (Volatility 3)", phase=PipelinePhase.SPECIALIZED_ASSESSMENT,
        target_type=TargetType.LOCAL_FILE, risk_level=RiskLevel.PASSIVE, binary_name="vol",
        version_args=["-h"], input_requirements=["local_memory_dump"],
        enabled=False, skip_reason="Requires a local RAM memory dump file.",
    ),
    ToolDefinition(
        name="foremost", display_name="Foremost", category="CTF & Forensics",
        description="File carving and data recovery", phase=PipelinePhase.SPECIALIZED_ASSESSMENT,
        target_type=TargetType.LOCAL_FILE, risk_level=RiskLevel.PASSIVE, binary_name="foremost",
        version_args=["-V"], input_requirements=["local_disk_or_file"],
        enabled=False, skip_reason="Requires a local raw file or disk image for file carving.",
    ),
    ToolDefinition(
        name="steghide", display_name="Steghide", category="CTF & Forensics",
        description="Steganography detection and extraction", phase=PipelinePhase.SPECIALIZED_ASSESSMENT,
        target_type=TargetType.LOCAL_FILE, risk_level=RiskLevel.PASSIVE, binary_name="steghide",
        version_args=["--version"], input_requirements=["local_media_file"],
        enabled=False, skip_reason="Requires a local image or audio file for steganography inspection.",
    ),
    ToolDefinition(
        name="exiftool", display_name="Exiftool", category="CTF & Forensics",
        description="Metadata reader", phase=PipelinePhase.SPECIALIZED_ASSESSMENT,
        target_type=TargetType.LOCAL_FILE, risk_level=RiskLevel.PASSIVE, binary_name="exiftool",
        version_args=["-ver"], input_requirements=["local_media_file"],
        enabled=False, skip_reason="Requires a local downloadable document or image file.",
    ),
    ToolDefinition(
        name="autopsy", display_name="Autopsy", category="CTF & Forensics",
        description="Digital forensics platform", phase=PipelinePhase.SPECIALIZED_ASSESSMENT,
        target_type=TargetType.LOCAL_FILE, risk_level=RiskLevel.PASSIVE, binary_name="autopsy",
        version_args=["-h"], input_requirements=["local_forensic_image"],
        enabled=False, skip_reason="GUI/interactive forensic case platform requiring local disk images.",
    ),
    ToolDefinition(
        name="sleuthkit", display_name="Sleuth Kit", category="CTF & Forensics",
        description="Digital forensics tools (fls)", phase=PipelinePhase.SPECIALIZED_ASSESSMENT,
        target_type=TargetType.LOCAL_FILE, risk_level=RiskLevel.PASSIVE, binary_name="fls",
        version_args=["-V"], input_requirements=["local_disk_image"],
        enabled=False, skip_reason="Requires a local filesystem or disk image file.",
    ),
]


class ToolRegistry:
    """Centralized V2 tool registry with safe argv construction and Kali verification."""

    def __init__(self, definitions: list[ToolDefinition] | None = None) -> None:
        self._tools: dict[str, ToolDefinition] = {}
        for td in (definitions or _TOOL_DEFINITIONS):
            self._tools[td.name.lower()] = td

    @property
    def total_tools(self) -> int:
        return len(self._tools)

    @property
    def all_tools(self) -> list[ToolDefinition]:
        return list(self._tools.values())

    @property
    def enabled_tools(self) -> list[ToolDefinition]:
        return [t for t in self._tools.values() if t.enabled]

    def get(self, name: str) -> ToolDefinition | None:
        return self._tools.get(name.lower())

    def get_phase_tools(self, phase: PipelinePhase) -> list[ToolDefinition]:
        """Return all tools assigned to a given phase in deterministic order."""
        return [t for t in self._tools.values() if t.phase == phase]

    def build_command_argv(self, tool: ToolDefinition, target_info: Any) -> list[str]:
        """Build safe argument array for executing `tool` against `target_info`."""
        if tool.argv_builder is not None:
            return tool.argv_builder(target_info)

        replacements = {
            "{url}": target_info.base_url,
            "{host}": target_info.hostname,
            "{ip}": target_info.primary_ip or target_info.hostname,
            "{port}": str(target_info.port or (443 if target_info.is_https else 80)),
            "{service_keyword}": target_info.primary_service_keyword or target_info.hostname,
            "{jwt}": target_info.jwt_token or "",
        }
        argv: list[str] = []
        for token in tool.command_args:
            val = token
            for k, v in replacements.items():
                if k in val:
                    val = val.replace(k, v)
            argv.append(val)
        return argv

    def verify_executables_in_kali(self) -> dict[str, dict[str, Any]]:
        """Verify actual binary paths inside sentinel_kali for all 77 registered tools."""
        bins = sorted({t.binary_name for t in self._tools.values()})
        for alias_list in TOOL_BINARY_ALIASES.values():
            for a in alias_list:
                if a not in bins:
                    bins.append(a)
        lines_cmd = " ; ".join(
            f'printf "%s=%s\\n" {shlex.quote(b)} "$(PATH="$PATH:/usr/local/bin:/root/go/bin:/root/.local/bin" command -v {shlex.quote(b)} 2>/dev/null || true)"'
            for b in bins
        )
        res = run_tool_on_kali(lines_cmd, timeout=15)
        found_map: dict[str, str] = {}
        for line in (res.get("stdout") or "").splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                if v.strip():
                    found_map[k.strip()] = v.strip()

        report: dict[str, dict[str, Any]] = {}
        for tool in self._tools.values():
            resolved = found_map.get(tool.binary_name, "")
            if not resolved:
                for alias in TOOL_BINARY_ALIASES.get(tool.name.lower(), []):
                    if found_map.get(alias):
                        resolved = found_map[alias]
                        break
            report[tool.name] = {
                "installed": bool(resolved),
                "binary_path": resolved or None,
                "enabled_in_pipeline": tool.enabled,
            }
        return report

    def get_summary(self) -> dict[str, Any]:
        enabled = self.enabled_tools
        disabled = [t for t in self._tools.values() if not t.enabled]
        return {
            "total_tools": self.total_tools,
            "enabled_tools": len(enabled),
            "registry_disabled_tools": len(disabled),
            "tools": [t.to_metadata_dict() for t in self._tools.values()],
        }


TOOL_REGISTRY = ToolRegistry()
