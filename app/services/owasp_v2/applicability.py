"""OWASP Pipeline V2 — Intelligent Tool Applicability Engine.

Evaluates whether each tool is applicable to the target based on:
- Target classification (URL, domain, IP, private/loopback lab, container, git repo)
- Discovered open ports (from Phase 4 Nmap/Rustscan)
- Discovered technologies (WordPress, WAF, HTTP servers from Phase 5)
- Discovered endpoints/subdomains/JWTs/service keywords
- Configured third-party API keys inside sentinel_kali (Shodan, Censys)
- Explicit authorization for intrusive testing

Inapplicable tools are explicitly marked SKIPPED with an exact recorded reason.
"""

from __future__ import annotations

import ipaddress
import logging
import re
from dataclasses import dataclass, field
from urllib.parse import urlparse

from app.services.owasp_v2.dependency_manager import PipelinePhase
from app.services.owasp_v2.tool_registry import TargetType, ToolDefinition

logger = logging.getLogger("sentinel.owasp_v2.applicability")


@dataclass
class TargetInfo:
    """Live enriched target context shared across pipeline phases."""

    raw_input: str
    base_url: str = ""
    hostname: str = ""
    port: int = 0
    scheme: str = ""
    path: str = "/"
    primary_ip: str = ""
    resolved_ips: list[str] = field(default_factory=list)

    is_url: bool = False
    is_ip: bool = False
    is_domain: bool = False
    is_private_or_local: bool = False
    is_https: bool = False
    is_http: bool = False
    is_git_repo: bool = False
    is_container_ref: bool = False

    web_reachable: bool = False
    tls_reachable: bool = False
    open_ports: set[int] = field(default_factory=set)
    port_scan_completed: bool = False
    detected_technologies: set[str] = field(default_factory=set)
    has_wordpress: bool = False
    discovered_urls: list[str] = field(default_factory=list)
    discovered_subdomains: list[str] = field(default_factory=list)
    sample_param_url: str = ""
    primary_service_keyword: str = ""
    jwt_token: str = ""
    configured_api_keys: set[str] = field(default_factory=set)
    allow_intrusive: bool = True

    def to_dict(self) -> dict:
        return {
            "raw_input": self.raw_input,
            "base_url": self.base_url,
            "hostname": self.hostname,
            "port": self.port,
            "scheme": self.scheme,
            "primary_ip": self.primary_ip,
            "resolved_ips": self.resolved_ips,
            "is_ip": self.is_ip,
            "is_domain": self.is_domain,
            "is_private_or_local": self.is_private_or_local,
            "web_reachable": self.web_reachable,
            "tls_reachable": self.tls_reachable,
            "open_ports": sorted(self.open_ports),
            "detected_technologies": sorted(self.detected_technologies),
            "has_wordpress": self.has_wordpress,
            "discovered_urls_count": len(self.discovered_urls),
            "discovered_subdomains_count": len(self.discovered_subdomains),
        }


def parse_target(raw_target: str, allow_intrusive: bool = True) -> TargetInfo:
    """Parse raw target string into structured TargetInfo."""
    cleaned = raw_target.strip()
    info = TargetInfo(raw_input=cleaned, allow_intrusive=allow_intrusive)

    if cleaned.startswith(("docker:", "container:")):
        info.is_container_ref = True
        info.hostname = cleaned.split(":", 1)[1].split(":")[0]
        return info

    if "://" in cleaned:
        parsed = urlparse(cleaned)
        info.is_url = True
        info.scheme = parsed.scheme.lower()
        info.hostname = (parsed.hostname or "").lower()
        info.port = parsed.port or (443 if info.scheme == "https" else 80)
        info.path = parsed.path or "/"
        info.is_https = info.scheme == "https"
        info.is_http = info.scheme == "http"
        port_part = "" if (
            (info.scheme == "https" and info.port == 443)
            or (info.scheme == "http" and info.port == 80)
        ) else f":{info.port}"
        info.base_url = f"{info.scheme}://{info.hostname}{port_part}{info.path}".rstrip("/")
        if parsed.query:
            info.base_url += f"?{parsed.query}"
            info.sample_param_url = info.base_url
    else:
        host_port = cleaned.split("/")[0]
        if ":" in host_port and not host_port.startswith("["):
            host_part, port_str = host_port.rsplit(":", 1)
            info.hostname = host_part.lower()
            try:
                info.port = int(port_str)
            except ValueError:
                info.port = 443
        else:
            info.hostname = host_port.lower()
            info.port = 443

        info.scheme = "http" if info.port in (80, 3000, 5000, 8000, 8080, 8888) else "https"
        info.is_https = info.scheme == "https"
        info.is_http = info.scheme == "http"
        info.is_url = True
        port_part = "" if (
            (info.scheme == "https" and info.port == 443)
            or (info.scheme == "http" and info.port == 80)
        ) else f":{info.port}"
        info.base_url = f"{info.scheme}://{info.hostname}{port_part}"

    lower_raw = cleaned.lower()
    if lower_raw.endswith(".git") or lower_raw.startswith("git@") or "github.com/" in lower_raw or "gitlab.com/" in lower_raw:
        info.is_git_repo = True

    try:
        ip_obj = ipaddress.ip_address(info.hostname.strip("[]"))
        info.is_ip = True
        info.primary_ip = str(ip_obj)
        info.resolved_ips = [str(ip_obj)]
        info.is_private_or_local = ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local
    except ValueError:
        info.is_domain = True
        if info.hostname in ("localhost", "localhost.localdomain") or info.hostname.endswith((".local", ".internal", ".test")):
            info.is_private_or_local = True

    return info


def enrich_target_from_output(info: TargetInfo, tool_name: str, stdout: str) -> None:
    """Incrementally enrich TargetInfo right after each tool finishes."""
    if not stdout.strip():
        return
    lower = stdout.lower()
    tname = tool_name.lower()

    if tname in ("nmap", "rustscan", "masscan"):
        info.port_scan_completed = True
        for m in re.finditer(r"(\d+)/tcp\s+open\s+(\S+)", stdout):
            port_num = int(m.group(1))
            svc = m.group(2).strip()
            info.open_ports.add(port_num)
            if port_num in (443, 8443) or "https" in svc or "ssl" in svc:
                info.tls_reachable = True
            if port_num in (80, 443, 3000, 5000, 8000, 8080, 8443) or "http" in svc:
                info.web_reachable = True
        for kw in ("apache", "nginx", "express", "iis", "tomcat", "openssh", "proftpd", "vsftpd", "wordpress", "drupal", "joomla", "mysql", "postgresql"):
            if kw in lower and not info.primary_service_keyword:
                info.primary_service_keyword = kw

    if tname in ("whatweb", "httpx", "nikto", "nuclei", "wafw00f"):
        info.web_reachable = True
        for tech in ("wordpress", "wp-content", "drupal", "joomla", "nginx", "apache", "express", "angular", "react", "php", "node", "cloudflare", "iis"):
            if tech in lower:
                canonical = "wordpress" if tech == "wp-content" else tech
                info.detected_technologies.add(canonical)
                if not info.primary_service_keyword and canonical not in ("react", "angular"):
                    info.primary_service_keyword = canonical
        if "wordpress" in info.detected_technologies:
            info.has_wordpress = True

    if tname in ("katana", "gospider", "waybackurls", "gau", "gobuster", "feroxbuster", "dirsearch", "ffuf"):
        for m in re.finditer(r"https?://[^\s\"'<>]+", stdout):
            u = m.group(0).rstrip(".,;)")
            if info.hostname in u and u not in info.discovered_urls:
                info.discovered_urls.append(u)
                if "?" in u and "=" in u and not info.sample_param_url:
                    info.sample_param_url = u
            if len(info.discovered_urls) >= 200:
                break

    if tname in ("subfinder", "amass", "dnsrecon", "fierce", "dnsenum", "theharvester") and info.is_domain:
        dom_re = re.compile(rf"\b([a-zA-Z0-9_-]+\.)+{re.escape(info.hostname)}\b")
        for m in dom_re.finditer(stdout):
            sub = m.group(0).lower()
            if sub not in info.discovered_subdomains:
                info.discovered_subdomains.append(sub)
            if len(info.discovered_subdomains) >= 500:
                break

    if not info.jwt_token:
        jwt_match = re.search(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}\b", stdout)
        if jwt_match:
            info.jwt_token = jwt_match.group(0)


def check_tool_applicability(
    tool: ToolDefinition,
    target_info: TargetInfo,
    completed_phases: set[PipelinePhase],
    installed_in_kali: bool = True,
) -> tuple[bool, str]:
    """Determine whether `tool` should run or be marked SKIPPED with an exact reason."""
    if not tool.enabled:
        return False, tool.skip_reason or "Disabled in V2 registry."

    if not installed_in_kali:
        return False, f"Executable '{tool.binary_name}' is not installed inside sentinel_kali."

    if tool.requires_intrusive_auth and not target_info.allow_intrusive:
        return False, "Intrusive injection/authentication testing disabled by scan policy."

    cond = tool.applicability_conditions or {}

    if tool.target_type == TargetType.LOCAL_FILE:
        return False, "Requires a local binary, disk image, memory dump, or IaC directory."

    if tool.target_type == TargetType.USERNAME:
        return False, "Requires a target username string rather than a network/web target."

    if tool.target_type == TargetType.HASH_STRING:
        return False, "Requires an extracted cryptographic hash string."

    if cond.get("requires_git_repo") and not target_info.is_git_repo:
        return False, f"Target '{target_info.raw_input}' is not a Git repository URL."

    if cond.get("requires_container_or_repo") and not (target_info.is_container_ref or target_info.is_git_repo):
        return False, f"Target '{target_info.raw_input}' is neither a container image nor a Git repository."

    if cond.get("target_type") == "domain" and (target_info.is_ip or target_info.is_private_or_local):
        return False, f"Domain-only DNS/OSINT tool skipped for IP or private/local target '{target_info.hostname}'."

    if cond.get("requires_public_target") and target_info.is_private_or_local:
        return False, f"External public OSINT/WHOIS lookup skipped for private/local target '{target_info.hostname}'."

    if cond.get("requires_resolved_ip") and not target_info.primary_ip:
        return False, f"Requires a resolved IP address; DNS resolution unavailable for '{target_info.hostname}'."

    if cond.get("requires_web") and not target_info.web_reachable and not target_info.is_url:
        return False, "Target did not respond on HTTP/HTTPS during target validation."

    if cond.get("requires_tls") and not target_info.tls_reachable and not target_info.is_https:
        return False, "Target endpoint is not TLS/HTTPS-enabled."

    if tool.requires_tech == "wordpress" and not target_info.has_wordpress:
        return False, "WordPress CMS was not detected during technology identification."

    if tool.requires_ports:
        if target_info.port_scan_completed:
            if not any(p in target_info.open_ports for p in tool.requires_ports):
                ports_str = ", ".join(str(p) for p in tool.requires_ports)
                return False, f"Required port(s) ({ports_str}) not open on target."
        else:
            ports_str = ", ".join(str(p) for p in tool.requires_ports)
            return False, f"Required service port(s) ({ports_str}) not confirmed open."

    if cond.get("requires_jwt_token") and not target_info.jwt_token:
        return False, "No JWT token was supplied or observed in responses."

    if cond.get("requires_subdomains") and not target_info.discovered_subdomains:
        return False, "No subdomains were discovered during Subdomain Discovery phase."

    if cond.get("requires_service_keyword") and not target_info.primary_service_keyword:
        return False, "No specific service/product banner identified for exploit advisory lookup."

    if cond.get("requires_api_key"):
        key_name = cond["requires_api_key"]
        if key_name not in target_info.configured_api_keys:
            return False, f"'{key_name}' API credentials are not configured inside sentinel_kali."

    return True, "Applicable"
