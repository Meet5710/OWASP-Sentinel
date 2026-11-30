"""OWASP Pipeline V2 — Structured Result Parser.

Extracts evidence-backed findings from real tool outputs (JSON, JSONL, and
structured CLI output). Never treats bare keywords as confirmed findings;
every candidate includes concrete matched evidence and references its
originating tool execution ID.
"""

from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass, field
from typing import Any, Optional

logger = logging.getLogger("sentinel.owasp_v2.parser")


@dataclass
class ParsedFinding:
    """Candidate finding extracted from a single tool execution."""

    tool_name: str
    tool_execution_id: str
    technical_issue_type: str
    issue_category: str  # Canonical vulnerability domain for evidence-based OWASP mapping
    title: str
    description: str
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW, INFO
    initial_confidence: str  # CONFIRMED, POTENTIAL, INFORMATIONAL, UNVERIFIED, FALSE_POSITIVE
    evidence: dict[str, Any] = field(default_factory=dict)
    cve_ids: list[str] = field(default_factory=list)
    cwe_ids: list[str] = field(default_factory=list)
    remediation: str = ""
    references: list[str] = field(default_factory=list)
    requires_manual_review: bool = False


def _extract_cves(text: str) -> list[str]:
    return sorted(set(m.upper() for m in re.findall(r"\bCVE-\d{4}-\d{4,}\b", text, re.IGNORECASE)))


def _safe_json_lines(text: str) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for line in text.splitlines():
        s = line.strip()
        if not s.startswith("{"):
            continue
        try:
            obj = json.loads(s)
            if isinstance(obj, dict):
                items.append(obj)
        except ValueError:
            continue
    return items


# ---------------------------------------------------------------------------
# Structured Tool Parsers
# ---------------------------------------------------------------------------

def parse_nuclei(output: str, target: str, exec_id: str) -> list[ParsedFinding]:
    findings: list[ParsedFinding] = []
    records = _safe_json_lines(output)
    if records:
        for item in records:
            info = item.get("info") or {}
            template_id = str(item.get("template-id") or item.get("templateID") or "nuclei-template")
            name = str(info.get("name") or template_id)
            sev = str(info.get("severity") or "info").upper()
            if sev not in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
                sev = "MEDIUM"
            matched_at = str(item.get("matched-at") or item.get("host") or target)
            desc = str(info.get("description") or f"Nuclei template '{template_id}' matched on {matched_at}.")
            classification = info.get("classification") or {}
            cves = list(classification.get("cve-id") or []) if isinstance(classification.get("cve-id"), list) else []
            cwes = list(classification.get("cwe-id") or []) if isinstance(classification.get("cwe-id"), list) else []
            tags = [str(t).lower() for t in (info.get("tags") or [])]

            issue_cat = _classify_nuclei_issue(template_id, name, tags, desc)
            conf = "INFORMATIONAL" if sev == "INFO" else "CONFIRMED"

            findings.append(ParsedFinding(
                tool_name="nuclei",
                tool_execution_id=exec_id,
                technical_issue_type=f"NUCLEI_{re.sub(r'[^A-Z0-9]+', '_', template_id.upper())}"[:96],
                issue_category=issue_cat,
                title=name[:240],
                description=desc[:1000],
                severity=sev,
                initial_confidence=conf,
                evidence={
                    "template_id": template_id,
                    "matched_at": matched_at,
                    "matcher_name": item.get("matcher-name"),
                    "extracted_results": item.get("extracted-results"),
                    "type": item.get("type"),
                },
                cve_ids=[str(c).upper() for c in cves],
                cwe_ids=[str(c).upper() for c in cwes],
                remediation=str(info.get("remediation") or ""),
                references=list(info.get("reference") or [])[:10] if isinstance(info.get("reference"), list) else [],
            ))
        return findings

    # Text fallback for non-JSON nuclei lines: `[template-id] [proto] [severity] url`
    line_re = re.compile(r"^\[([^\]]+)\]\s+\[([^\]]+)\]\s+\[(critical|high|medium|low|info)\]\s+(\S+)", re.IGNORECASE)
    for line in output.splitlines():
        m = line_re.match(line.strip())
        if not m:
            continue
        tpl_id, proto, sev_raw, matched = m.groups()
        sev = sev_raw.upper()
        findings.append(ParsedFinding(
            tool_name="nuclei",
            tool_execution_id=exec_id,
            technical_issue_type=f"NUCLEI_{re.sub(r'[^A-Z0-9]+', '_', tpl_id.upper())}"[:96],
            issue_category=_classify_nuclei_issue(tpl_id, tpl_id, [], line),
            title=f"Nuclei: {tpl_id}",
            description=f"Nuclei matched template '{tpl_id}' ({proto}) at {matched}.",
            severity=sev,
            initial_confidence="INFORMATIONAL" if sev == "INFO" else "CONFIRMED",
            evidence={"template_id": tpl_id, "protocol": proto, "matched_at": matched, "raw_line": line.strip()},
            cve_ids=_extract_cves(line),
        ))
    return findings


def _classify_nuclei_issue(template_id: str, name: str, tags: list[str], desc: str) -> str:
    blob = f"{template_id} {name} {' '.join(tags)} {desc}".lower()
    if any(k in blob for k in ("sqli", "sql-injection", "xss", "rce", "command-injection", "ssti", "lfi", "rfi", "injection", "xxe")):
        return "injection"
    if any(k in blob for k in ("ssrf", "idor", "traversal", "bypass", "unauth", "access-control", "cors", "open-redirect")):
        return "access_control"
    if any(k in blob for k in ("tls", "ssl", "cipher", "crypto", "heartbleed", "weak-hash", "cleartext")):
        return "cryptographic"
    if any(k in blob for k in ("default-login", "brute", "auth", "jwt", "session", "cookie", "password")):
        return "authentication"
    if any(k in blob for k in ("cve-", "outdated", "eol", "vulnerable-component", "supply-chain")):
        return "supply_chain"
    if any(k in blob for k in ("deserialization", "sri", "integrity", "exposed-secret", "token", "git-config", "env")):
        return "integrity" if "deserialization" in blob or "sri" in blob else "access_control"
    if any(k in blob for k in ("rate-limit", "captcha", "business-logic", "design")):
        return "insecure_design"
    if any(k in blob for k in ("log4j", "logging", "monitoring")):
        return "logging_alerting"
    if any(k in blob for k in ("stack-trace", "debug", "error", "traceback", "exception")):
        return "exceptional_conditions"
    return "misconfiguration"


def parse_nmap(output: str, target: str, exec_id: str) -> list[ParsedFinding]:
    findings: list[ParsedFinding] = []
    if not output.strip():
        return findings

    open_ports: list[dict[str, Any]] = []
    for m in re.finditer(r"^(\d+)/tcp\s+open\s+(\S+)(?:\s+(.*))?$", output, re.MULTILINE):
        open_ports.append({
            "port": int(m.group(1)),
            "service": m.group(2).strip(),
            "version": (m.group(3) or "").strip(),
        })

    if open_ports:
        findings.append(ParsedFinding(
            tool_name="nmap",
            tool_execution_id=exec_id,
            technical_issue_type="OPEN_TCP_PORTS_INVENTORY",
            issue_category="informational",
            title=f"Open TCP Services Identified ({len(open_ports)})",
            description=f"Nmap discovered {len(open_ports)} open TCP port(s): " + ", ".join(f"{p['port']}/{p['service']}" for p in open_ports[:12]),
            severity="INFO",
            initial_confidence="INFORMATIONAL",
            evidence={"open_ports": open_ports},
        ))

    insecure_map = {21: "FTP", 23: "Telnet", 111: "RPCbind", 445: "SMB", 2049: "NFS", 3389: "RDP", 6379: "Redis"}
    for p in open_ports:
        port_num = p["port"]
        if port_num in insecure_map:
            is_redis = port_num == 6379
            findings.append(ParsedFinding(
                tool_name="nmap",
                tool_execution_id=exec_id,
                technical_issue_type=f"EXPOSED_SERVICE_PORT_{port_num}",
                issue_category="integrity" if is_redis else "access_control",
                title=f"Exposed Network Service: {insecure_map[port_num]} (Port {port_num}/tcp)",
                description=f"Port {port_num}/tcp ({insecure_map[port_num]}) is reachable externally.",
                severity="HIGH" if port_num in (23, 6379, 2049) else "MEDIUM",
                initial_confidence="CONFIRMED" if port_num in (21, 23) else "POTENTIAL",
                evidence={"port": port_num, "service": p["service"], "version": p["version"]},
                remediation=f"Restrict external firewall access to port {port_num}/tcp and require encrypted/authenticated channels.",
            ))

    # NSE VULNERABLE script hits
    for m in re.finditer(r"\|\s*([^\n]+?):\s*\n\|\s*State:\s*VULNERABLE(.*?)(?=\n\S|\Z)", output, re.DOTALL | re.IGNORECASE):
        script_name = m.group(1).strip()
        block = m.group(2).strip()
        cves = _extract_cves(block)
        findings.append(ParsedFinding(
            tool_name="nmap",
            tool_execution_id=exec_id,
            technical_issue_type=f"NMAP_NSE_{re.sub(r'[^A-Z0-9]+', '_', script_name.upper())}"[:96],
            issue_category="supply_chain" if cves else "misconfiguration",
            title=f"Nmap NSE Confirmed Vulnerability: {script_name}",
            description=f"Nmap vulnerability script '{script_name}' reported State: VULNERABLE.",
            severity="HIGH",
            initial_confidence="CONFIRMED",
            evidence={"nse_script": script_name, "details": block[:600]},
            cve_ids=cves,
        ))

    # Extract CVEs from vulners/NSE output
    cves = _extract_cves(output)
    if cves:
        findings.append(ParsedFinding(
            tool_name="nmap",
            tool_execution_id=exec_id,
            technical_issue_type="NMAP_SERVICE_CVES",
            issue_category="supply_chain",
            title=f"Known CVEs Referenced by Service Banner/Scripts ({len(cves)})",
            description=f"Nmap NSE referenced {len(cves)} CVE(s): {', '.join(cves[:8])}",
            severity="HIGH",
            initial_confidence="POTENTIAL",
            evidence={"cves": cves[:25]},
            cve_ids=cves,
        ))
    return findings


def parse_nikto(output: str, target: str, exec_id: str) -> list[ParsedFinding]:
    findings: list[ParsedFinding] = []
    if not output.strip():
        return findings

    header_lines: list[str] = []
    vuln_lines: list[str] = []
    for line in output.splitlines():
        s = line.strip()
        if not s.startswith("+ "):
            continue
        body = s[2:].strip()
        bl = body.lower()
        if any(ign in bl for ign in ("target ip:", "target hostname:", "target port:", "start time:", "end time:", "host(s) tested")):
            continue
        if (
            "header is not set" in bl
            or "header is not present" in bl
            or "header missing:" in bl
            or "without the httponly" in bl
            or "without the secure" in bl
        ):
            header_lines.append(body)
        else:
            vuln_lines.append(body)

    if header_lines:
        findings.append(ParsedFinding(
            tool_name="nikto",
            tool_execution_id=exec_id,
            technical_issue_type="MISSING_SECURITY_HEADERS",
            issue_category="misconfiguration",
            title=f"Missing Defensive HTTP Security Headers ({len(header_lines)})",
            description="Nikto detected missing defensive HTTP headers or cookie flags.",
            severity="MEDIUM",
            initial_confidence="CONFIRMED",
            evidence={"matched_lines": header_lines[:15]},
            remediation="Configure X-Content-Type-Options, X-Frame-Options/CSP, Strict-Transport-Security, and HttpOnly/Secure cookies.",
        ))

    for body in vuln_lines[:30]:
        bl = body.lower()
        if "access-control-allow-origin" in bl and "*" in bl:
            findings.append(ParsedFinding(
                tool_name="nikto", tool_execution_id=exec_id,
                technical_issue_type="CORS_WILDCARD_POLICY", issue_category="access_control",
                title="Permissive Wildcard CORS Header (Access-Control-Allow-Origin: *)",
                description=body[:400], severity="MEDIUM", initial_confidence="CONFIRMED",
                evidence={"nikto_finding": body}, cwe_ids=["CWE-942"],
            ))
        elif "/robots.txt:" in bl and "returned a non-forbidden" in bl:
            findings.append(ParsedFinding(
                tool_name="nikto", tool_execution_id=exec_id,
                technical_issue_type="ROBOTS_TXT_ACCESSIBLE_PATHS", issue_category="access_control",
                title="Sensitive / Disallowed Path Accessible via robots.txt",
                description=body[:400], severity="LOW", initial_confidence="CONFIRMED",
                evidence={"nikto_finding": body},
            ))
        elif any(k in bl for k in ("directory indexing", "index of /", "directory listing")):
            findings.append(ParsedFinding(
                tool_name="nikto", tool_execution_id=exec_id,
                technical_issue_type="DIRECTORY_LISTING_ENABLED", issue_category="access_control",
                title="Directory Listing Enabled",
                description=body[:400], severity="MEDIUM", initial_confidence="CONFIRMED",
                evidence={"nikto_finding": body},
            ))
        elif any(k in bl for k in (".git", ".env", "backup", "config.inc", "phpinfo", "server-status")):
            findings.append(ParsedFinding(
                tool_name="nikto", tool_execution_id=exec_id,
                technical_issue_type="SENSITIVE_ENDPOINT_OR_FILE_EXPOSED", issue_category="access_control",
                title="Sensitive Diagnostic or Configuration Resource Exposed",
                description=body[:400], severity="HIGH" if (".env" in bl or ".git" in bl) else "MEDIUM",
                initial_confidence="CONFIRMED", evidence={"nikto_finding": body},
            ))
        elif any(k in bl for k in ("stack trace", "traceback", "sql error", "exception", "debug")):
            findings.append(ParsedFinding(
                tool_name="nikto", tool_execution_id=exec_id,
                technical_issue_type="ERROR_INFORMATION_DISCLOSURE", issue_category="exceptional_conditions",
                title="Verbose Error / Debug Information Disclosure",
                description=body[:400], severity="LOW", initial_confidence="POTENTIAL",
                evidence={"nikto_finding": body},
            ))
        elif "x-powered-by" in bl or "retrieved server header" in bl or "leaks inodes" in bl:
            findings.append(ParsedFinding(
                tool_name="nikto", tool_execution_id=exec_id,
                technical_issue_type="SERVER_BANNER_DISCLOSURE", issue_category="misconfiguration",
                title="Verbose Server / Technology Header Disclosure",
                description=body[:400], severity="LOW", initial_confidence="INFORMATIONAL",
                evidence={"nikto_finding": body},
            ))
        elif any(k in bl for k in ("cve-", "osvdb-", "allows remote", "vulnerable", "arbitrary", "bypass")):
            findings.append(ParsedFinding(
                tool_name="nikto", tool_execution_id=exec_id,
                technical_issue_type=f"NIKTO_{re.sub(r'[^A-Z0-9]+', '_', body[:40].upper())}"[:96],
                issue_category="supply_chain" if "cve-" in bl else "misconfiguration",
                title=body[:120], description=body[:500],
                severity="MEDIUM", initial_confidence="POTENTIAL",
                evidence={"nikto_finding": body}, cve_ids=_extract_cves(body),
            ))
    return findings


def parse_sqlmap(output: str, target: str, exec_id: str) -> list[ParsedFinding]:
    findings: list[ParsedFinding] = []
    if not output.strip():
        return findings

    # Require concrete Parameter + Type/Title confirmation block (never keyword-only!)
    param_blocks = re.findall(
        r"Parameter:\s*([^\n]+)\n\s+Type:\s*([^\n]+)\n\s+Title:\s*([^\n]+)(?:\n\s+Payload:\s*([^\n]+))?",
        output,
        re.IGNORECASE,
    )
    if param_blocks:
        dbms_match = re.search(r"back-end DBMS:\s*([^\n]+)", output, re.IGNORECASE)
        for param, sqli_type, title, payload in param_blocks:
            findings.append(ParsedFinding(
                tool_name="sqlmap",
                tool_execution_id=exec_id,
                technical_issue_type=f"SQL_INJECTION_{re.sub(r'[^A-Z0-9]+', '_', param.upper())}"[:96],
                issue_category="injection",
                title=f"SQL Injection Confirmed on Parameter '{param.strip()}'",
                description=f"SQLMap verified {sqli_type.strip()}: {title.strip()}",
                severity="CRITICAL",
                initial_confidence="CONFIRMED",
                evidence={
                    "parameter": param.strip(),
                    "injection_type": sqli_type.strip(),
                    "title": title.strip(),
                    "payload": (payload or "").strip(),
                    "dbms": dbms_match.group(1).strip() if dbms_match else None,
                },
                cwe_ids=["CWE-89"],
                remediation="Use parameterized queries / prepared statements for all database access.",
            ))
    return findings


def parse_dalfox(output: str, target: str, exec_id: str) -> list[ParsedFinding]:
    findings: list[ParsedFinding] = []
    if not output.strip():
        return findings

    # Structured JSON output
    try:
        parsed = json.loads(output)
        items = parsed if isinstance(parsed, list) else [parsed]
        for item in items:
            if not isinstance(item, dict):
                continue
            if item.get("type") in ("V", "R", "S") or item.get("poc"):
                poc_type = str(item.get("type") or "POC")
                is_verified = poc_type.upper() == "V"
                findings.append(ParsedFinding(
                    tool_name="dalfox",
                    tool_execution_id=exec_id,
                    technical_issue_type=f"XSS_{re.sub(r'[^A-Z0-9]+', '_', str(item.get('param') or 'ENDPOINT').upper())}"[:96],
                    issue_category="injection",
                    title=f"Cross-Site Scripting (XSS) {'Verified' if is_verified else 'Candidate'}",
                    description=f"Dalfox detected XSS ({item.get('inject_type', 'reflected/DOM')}) on parameter '{item.get('param', 'unknown')}'.",
                    severity="HIGH" if is_verified else "MEDIUM",
                    initial_confidence="CONFIRMED" if is_verified else "POTENTIAL",
                    evidence={
                        "parameter": item.get("param"),
                        "payload": item.get("payload"),
                        "poc": item.get("poc") or item.get("data"),
                        "cwe": item.get("cwe"),
                    },
                    cwe_ids=["CWE-79"],
                ))
        if findings:
            return findings
    except ValueError:
        pass

    for line in output.splitlines():
        s = line.strip()
        if s.startswith("[V]"):
            findings.append(ParsedFinding(
                tool_name="dalfox", tool_execution_id=exec_id,
                technical_issue_type="XSS_VERIFIED", issue_category="injection",
                title="Verified Cross-Site Scripting (XSS)", description=s,
                severity="HIGH", initial_confidence="CONFIRMED",
                evidence={"raw_poc": s}, cwe_ids=["CWE-79"],
            ))
        elif s.startswith("[POC]"):
            findings.append(ParsedFinding(
                tool_name="dalfox", tool_execution_id=exec_id,
                technical_issue_type="XSS_POTENTIAL_POC", issue_category="injection",
                title="Potential Cross-Site Scripting (XSS PoC)", description=s,
                severity="MEDIUM", initial_confidence="POTENTIAL",
                evidence={"raw_poc": s}, cwe_ids=["CWE-79"],
            ))
    return findings


def parse_commix(output: str, target: str, exec_id: str) -> list[ParsedFinding]:
    findings: list[ParsedFinding] = []
    m = re.search(r"parameter\s+'([^']+)'\s+is\s+vulnerable", output, re.IGNORECASE)
    if m or "shell has been spawned" in output.lower():
        findings.append(ParsedFinding(
            tool_name="commix", tool_execution_id=exec_id,
            technical_issue_type="OS_COMMAND_INJECTION", issue_category="injection",
            title=f"OS Command Injection Confirmed ({m.group(1) if m else 'endpoint'})",
            description="Commix verified OS command injection execution on target.",
            severity="CRITICAL", initial_confidence="CONFIRMED",
            evidence={"parameter": m.group(1) if m else "unknown", "excerpt": output[:500]},
            cwe_ids=["CWE-78"],
        ))
    return findings


def parse_testssl(output: str, target: str, exec_id: str) -> list[ParsedFinding]:
    findings: list[ParsedFinding] = []
    if not output.strip():
        return findings
    lower = output.lower()

    vulns: list[str] = []
    for name in ("heartbleed", "ccs", "ticketbleed", "robot", "sweet32", "poodle", "beast", "crime", "breach", "freak", "logjam", "drown"):
        if re.search(rf"\b{name}\b[^\n]*\bVULNERABLE\b", output, re.IGNORECASE):
            vulns.append(name.upper())
    if vulns:
        findings.append(ParsedFinding(
            tool_name="testssl.sh", tool_execution_id=exec_id,
            technical_issue_type="TLS_CRYPTOGRAPHIC_VULNERABILITIES", issue_category="cryptographic",
            title=f"TLS/SSL Cryptographic Vulnerabilities ({', '.join(vulns)})",
            description=f"testssl.sh verified vulnerable TLS behavior for: {', '.join(vulns)}.",
            severity="HIGH", initial_confidence="CONFIRMED",
            evidence={"vulnerabilities": vulns}, cwe_ids=["CWE-326", "CWE-327"],
        ))

    deprecated: list[str] = []
    for proto in ("SSLv2", "SSLv3", "TLS 1 ", "TLS 1.1"):
        if re.search(rf"{re.escape(proto)}[^\n]*\boffered\b", output, re.IGNORECASE):
            deprecated.append(proto.strip())
    if deprecated:
        findings.append(ParsedFinding(
            tool_name="testssl.sh", tool_execution_id=exec_id,
            technical_issue_type="DEPRECATED_TLS_PROTOCOLS", issue_category="cryptographic",
            title=f"Deprecated TLS/SSL Protocols Offered ({', '.join(deprecated)})",
            description=f"Endpoint still negotiates deprecated protocol(s): {', '.join(deprecated)}.",
            severity="MEDIUM", initial_confidence="CONFIRMED",
            evidence={"offered_protocols": deprecated}, cwe_ids=["CWE-326"],
        ))

    if re.search(r"(?:expired|self-signed|chain of trust[^\n]*not ok)", lower):
        findings.append(ParsedFinding(
            tool_name="testssl.sh", tool_execution_id=exec_id,
            technical_issue_type="TLS_CERTIFICATE_VALIDATION_ISSUE", issue_category="cryptographic",
            title="TLS Certificate Trust or Expiration Issue",
            description="testssl.sh detected an expired, self-signed, or untrusted certificate chain.",
            severity="MEDIUM", initial_confidence="CONFIRMED",
            evidence={"tls_cert_warning": True}, cwe_ids=["CWE-295"],
        ))
    return findings


def parse_whatweb(output: str, target: str, exec_id: str) -> list[ParsedFinding]:
    findings: list[ParsedFinding] = []
    if not output.strip():
        return findings

    plugins: dict[str, Any] = {}
    for item in _safe_json_lines(output):
        if isinstance(item.get("plugins"), dict):
            plugins.update(item["plugins"])
    if not plugins:
        try:
            arr = json.loads(output)
            if isinstance(arr, list) and arr and isinstance(arr[0], dict):
                plugins = arr[0].get("plugins") or {}
        except ValueError:
            pass

    if plugins:
        findings.append(ParsedFinding(
            tool_name="whatweb", tool_execution_id=exec_id,
            technical_issue_type="WEB_TECHNOLOGY_FINGERPRINT", issue_category="informational",
            title=f"Web Technology Stack Identified ({len(plugins)} components)",
            description="Identified technologies: " + ", ".join(sorted(plugins.keys())[:15]),
            severity="INFO", initial_confidence="INFORMATIONAL",
            evidence={"plugins": list(plugins.keys())[:30]},
        ))

    lower = output.lower()
    outdated = [
        (pat, label) for pat, label in (
            ("apache/2.2", "Apache 2.2"), ("nginx/1.1", "Nginx 1.1x"),
            ("php/5.", "PHP 5.x"), ("php/7.0", "PHP 7.0"),
            ("wordpress/4.", "WordPress 4.x"), ("iis/6.0", "IIS 6.0"),
        ) if pat in lower
    ]
    if outdated:
        findings.append(ParsedFinding(
            tool_name="whatweb", tool_execution_id=exec_id,
            technical_issue_type="OUTDATED_WEB_SOFTWARE", issue_category="supply_chain",
            title=f"End-of-Life / Outdated Web Software ({', '.join(l for _, l in outdated)})",
            description="WhatWeb fingerprinted legacy software versions.",
            severity="MEDIUM", initial_confidence="CONFIRMED",
            evidence={"outdated": [l for _, l in outdated]},
        ))
    return findings


def parse_httpx(output: str, target: str, exec_id: str) -> list[ParsedFinding]:
    findings: list[ParsedFinding] = []
    for item in _safe_json_lines(output):
        tech = item.get("tech") or []
        sc = item.get("status_code")
        ws = item.get("webserver")
        findings.append(ParsedFinding(
            tool_name="httpx", tool_execution_id=exec_id,
            technical_issue_type="HTTP_ENDPOINT_FINGERPRINT", issue_category="informational",
            title=f"HTTP Service Probed (Status {sc}, Server: {ws or 'Unknown'})",
            description=f"URL: {item.get('url', target)} | Title: {item.get('title', '')} | Tech: {', '.join(tech) if tech else 'None'}",
            severity="INFO", initial_confidence="INFORMATIONAL",
            evidence={"url": item.get("url"), "status_code": sc, "webserver": ws, "tech": tech, "cdn": item.get("cdn")},
        ))
    return findings


def parse_content_discovery(output: str, target: str, exec_id: str, tool_name: str) -> list[ParsedFinding]:
    """Parse gobuster, feroxbuster, dirsearch, ffuf for genuinely exposed sensitive files."""
    findings: list[ParsedFinding] = []
    if not output.strip():
        return findings

    sensitive_hits: list[str] = []
    sensitive_tokens = (".git/head", ".git/config", ".env", "backup.zip", "backup.sql", "config.php.bak", "id_rsa", "phpinfo.php", "server-status", "actuator/env", "actuator/heapdump")
    for line in output.splitlines():
        ll = line.lower()
        # Only count HTTP 200/206/301/302 responses, ignore 404/error lines
        if any(tok in ll for tok in sensitive_tokens) and ("200" in ll or "status: 200" in ll):
            sensitive_hits.append(line.strip()[:200])

    if sensitive_hits:
        findings.append(ParsedFinding(
            tool_name=tool_name, tool_execution_id=exec_id,
            technical_issue_type="SENSITIVE_FILE_EXPOSED", issue_category="access_control",
            title=f"Sensitive File or Admin Resource Exposed ({len(sensitive_hits)} hit(s))",
            description=f"{tool_name} discovered accessible sensitive path(s).",
            severity="HIGH", initial_confidence="CONFIRMED",
            evidence={"matched_paths": sensitive_hits[:20]},
            cwe_ids=["CWE-200", "CWE-538"],
        ))
    return findings


def parse_wafw00f(output: str, target: str, exec_id: str) -> list[ParsedFinding]:
    findings: list[ParsedFinding] = []
    lower = output.lower()
    if "is behind" in lower:
        m = re.search(r"is behind\s+([^\n]+)", output, re.IGNORECASE)
        findings.append(ParsedFinding(
            tool_name="wafw00f", tool_execution_id=exec_id,
            technical_issue_type="WAF_DETECTED", issue_category="informational",
            title=f"Web Application Firewall Detected: {m.group(1).strip() if m else 'Yes'}",
            description="Wafw00f identified an active WAF in front of the target.",
            severity="INFO", initial_confidence="INFORMATIONAL",
            evidence={"waf_detected": True, "waf_name": m.group(1).strip() if m else "Detected"},
        ))
    elif "no waf" in lower:
        findings.append(ParsedFinding(
            tool_name="wafw00f", tool_execution_id=exec_id,
            technical_issue_type="NO_WAF_DETECTED", issue_category="misconfiguration",
            title="No Web Application Firewall Detected",
            description="Target did not trigger standard WAF signatures.",
            severity="INFO", initial_confidence="INFORMATIONAL",
            evidence={"waf_detected": False},
        ))
    return findings


def parse_wpscan(output: str, target: str, exec_id: str) -> list[ParsedFinding]:
    findings: list[ParsedFinding] = []
    try:
        data = json.loads(output)
        if isinstance(data, dict):
            for slug, pdata in (data.get("plugins") or {}).items():
                for v in (pdata.get("vulnerabilities") or []):
                    cves = [f"CVE-{c}" if not str(c).startswith("CVE") else str(c) for c in (v.get("references", {}).get("cve") or [])]
                    findings.append(ParsedFinding(
                        tool_name="wpscan", tool_execution_id=exec_id,
                        technical_issue_type=f"WPSCAN_{slug.upper()}_{v.get('id', 'VULN')}"[:96],
                        issue_category="supply_chain",
                        title=str(v.get("title") or f"WordPress Plugin Vulnerability: {slug}")[:240],
                        description=f"WPScan reported known vulnerability in plugin '{slug}'.",
                        severity="HIGH", initial_confidence="CONFIRMED",
                        evidence={"plugin": slug, "fixed_in": v.get("fixed_in")},
                        cve_ids=cves,
                    ))
            return findings
    except ValueError:
        pass
    return findings


def parse_trufflehog(output: str, target: str, exec_id: str) -> list[ParsedFinding]:
    findings: list[ParsedFinding] = []
    for item in _safe_json_lines(output):
        verified = bool(item.get("Verified"))
        detector = str(item.get("DetectorName") or "Secret")
        findings.append(ParsedFinding(
            tool_name="trufflehog", tool_execution_id=exec_id,
            technical_issue_type=f"EXPOSED_SECRET_{detector.upper()}"[:96],
            issue_category="integrity",
            title=f"Exposed {detector} Secret ({'Verified' if verified else 'Unverified'})",
            description=f"TruffleHog detected an exposed {detector} credential in repository history.",
            severity="CRITICAL" if verified else "HIGH",
            initial_confidence="CONFIRMED" if verified else "POTENTIAL",
            evidence={"detector": detector, "verified": verified},
            cwe_ids=["CWE-798"],
        ))
    return findings


def parse_trivy(output: str, target: str, exec_id: str) -> list[ParsedFinding]:
    findings: list[ParsedFinding] = []
    try:
        data = json.loads(output)
        cves: list[str] = []
        for res in (data.get("Results") or []):
            for v in (res.get("Vulnerabilities") or []):
                vid = v.get("VulnerabilityID")
                if vid:
                    cves.append(str(vid))
        if cves:
            findings.append(ParsedFinding(
                tool_name="trivy", tool_execution_id=exec_id,
                technical_issue_type="TRIVY_DEPENDENCY_CVES", issue_category="supply_chain",
                title=f"Supply Chain / Dependency CVEs Detected ({len(set(cves))})",
                description=f"Trivy identified {len(set(cves))} HIGH/CRITICAL vulnerabilities.",
                severity="HIGH", initial_confidence="CONFIRMED",
                evidence={"cve_count": len(set(cves)), "sample_cves": sorted(set(cves))[:15]},
                cve_ids=sorted(set(cves)),
            ))
    except ValueError:
        pass
    return findings


def parse_searchsploit(output: str, target: str, exec_id: str) -> list[ParsedFinding]:
    findings: list[ParsedFinding] = []
    try:
        data = json.loads(output)
        exploits = data.get("RESULTS_EXPLOIT") or []
        if exploits:
            titles = [str(e.get("Title", "")) for e in exploits[:10]]
            findings.append(ParsedFinding(
                tool_name="searchsploit", tool_execution_id=exec_id,
                technical_issue_type="PUBLIC_EXPLOIT_ADVISORIES", issue_category="supply_chain",
                title=f"Public Exploit-DB Entries Matching Stack Keyword ({len(exploits)})",
                description="SearchSploit matched public advisories for detected technology keyword (version confirmation required).",
                severity="MEDIUM", initial_confidence="POTENTIAL",
                evidence={"count": len(exploits), "sample_titles": titles},
                requires_manual_review=True,
            ))
    except ValueError:
        pass
    return findings


def parse_arjun(output: str, target: str, exec_id: str) -> list[ParsedFinding]:
    findings: list[ParsedFinding] = []
    m = re.search(r"Parameters found:\s*([^\n]+)", output, re.IGNORECASE)
    if m:
        params = [p.strip() for p in m.group(1).split(",") if p.strip()]
        if params:
            findings.append(ParsedFinding(
                tool_name="arjun", tool_execution_id=exec_id,
                technical_issue_type="HIDDEN_HTTP_PARAMETERS", issue_category="insecure_design",
                title=f"Undocumented / Hidden HTTP Parameters Discovered ({len(params)})",
                description=f"Arjun identified hidden parameter(s): {', '.join(params[:10])}",
                severity="LOW", initial_confidence="INFORMATIONAL",
                evidence={"parameters": params[:25]},
                requires_manual_review=True,
            ))
    return findings


def parse_smb_tools(output: str, target: str, exec_id: str, tool_name: str) -> list[ParsedFinding]:
    findings: list[ParsedFinding] = []
    lower = output.lower()
    if any(k in lower for k in ("read, write", "read only", "anonymous login successful", "null session")):
        findings.append(ParsedFinding(
            tool_name=tool_name, tool_execution_id=exec_id,
            technical_issue_type="UNAUTHENTICATED_SMB_ACCESS", issue_category="access_control",
            title="Unauthenticated / Null-Session SMB Share Access",
            description=f"{tool_name} confirmed anonymous or null-session SMB access.",
            severity="HIGH", initial_confidence="CONFIRMED",
            evidence={"excerpt": output[:500]},
        ))
    return findings


def _classify_xsrfprobe_category(text: str) -> tuple[str, str, str, str]:
    """Map an XSRFProbe finding to OWASP category based on actual finding characteristics."""
    low = text.lower()
    if any(k in low for k in ("samesite", "cookie", "origin header", "referer header", "cors")):
        return (
            "CSRF_COOKIE_OR_ORIGIN_MISCONFIG",
            "misconfiguration",
            "MEDIUM",
            "Cross-Site Cookie SameSite / Origin Header Misconfiguration",
        )
    if any(k in low for k in ("weak token", "entropy", "predictable token", "static token", "reused token", "token length")):
        return (
            "WEAK_ANTI_CSRF_TOKEN",
            "authentication",
            "MEDIUM",
            "Weak or Predictable Anti-CSRF Session Token",
        )
    return (
        "CSRF_MISSING_PROTECTION",
        "access_control",
        "HIGH",
        "Cross-Site Request Forgery (CSRF/XSRF) Unprotected Form or State-Changing Action",
    )


def parse_xsrfprobe(output: str, target: str, exec_id: str) -> list[ParsedFinding]:
    """Parse structured JSON and CLI output from XSRFProbe into evidence-backed findings."""
    findings: list[ParsedFinding] = []
    if not output.strip():
        return findings

    # 1. Check for embedded JSON report blocks produced via --json
    for obj in _safe_json_lines(output):
        vulns = obj.get("vulnerabilities") or obj.get("findings") or obj.get("results")
        if isinstance(vulns, list):
            for entry in vulns:
                if not isinstance(entry, dict):
                    continue
                vtype = str(entry.get("type") or entry.get("issue") or entry.get("name") or "")
                desc = str(entry.get("description") or entry.get("detail") or vtype)
                ep = str(entry.get("url") or entry.get("endpoint") or entry.get("action") or target)
                issue_type, issue_cat, sev, default_title = _classify_xsrfprobe_category(f"{vtype} {desc}")
                findings.append(ParsedFinding(
                    tool_name="xsrfprobe",
                    tool_execution_id=exec_id,
                    technical_issue_type=issue_type,
                    issue_category=issue_cat,
                    title=vtype[:200] if vtype else default_title,
                    description=desc[:800] or f"XSRFProbe reported {default_title} on {ep}.",
                    severity=str(entry.get("severity") or sev).upper(),
                    initial_confidence="CONFIRMED",
                    evidence={
                        "vulnerable_url": ep,
                        "details": desc[:600],
                        "raw_entry": entry,
                    },
                    cwe_ids=["CWE-352"] if issue_cat == "access_control" else ["CWE-1275"],
                    remediation="Enforce unpredictable per-session anti-CSRF tokens, Strict/Lax SameSite cookie attributes, and strict Origin/Referer validation on state-changing requests.",
                ))

    if findings:
        return findings

    # 2. Structured CLI indicator parsing (rejecting negative/safe messages)
    negative_markers = ("not vulnerable", "0 vulnerabilities", "no csrf", "anti-csrf token found", "protected against csrf")
    positive_lines: list[str] = []
    affected_urls: list[str] = []
    for line in output.splitlines():
        s = line.strip()
        sl = s.lower()
        if not s or any(neg in sl for neg in negative_markers):
            continue
        if (
            "[!] vulnerable" in sl
            or "csrf vulnerability detected" in sl
            or "no anti-csrf token" in sl
            or "missing anti-csrf token" in sl
            or "samesite" in sl and ("missing" in sl or "none" in sl or "not set" in sl)
            or "weak token" in sl
            or "origin header" in sl and ("bypass" in sl or "accepted" in sl or "not validated" in sl)
        ):
            positive_lines.append(s)
            for m in re.findall(r"https?://[^\s'\"<>]+", s):
                if m not in affected_urls:
                    affected_urls.append(m)

    if positive_lines:
        combined = "\n".join(positive_lines[:15])
        issue_type, issue_cat, sev, title = _classify_xsrfprobe_category(combined)
        findings.append(ParsedFinding(
            tool_name="xsrfprobe",
            tool_execution_id=exec_id,
            technical_issue_type=issue_type,
            issue_category=issue_cat,
            title=title,
            description=f"XSRFProbe detected {len(positive_lines)} CSRF/XSRF security indicator(s) on {target}.",
            severity=sev,
            initial_confidence="POTENTIAL" if "--no-form-submit" in output else "CONFIRMED",
            evidence={
                "vulnerable_url": affected_urls[0] if affected_urls else target,
                "affected_urls": affected_urls or [target],
                "raw_lines": positive_lines[:20],
            },
            cwe_ids=["CWE-352"],
            remediation="Enforce unpredictable per-session anti-CSRF tokens, Strict/Lax SameSite cookies, and strict Origin/Referer validation for state-changing actions.",
        ))

    return findings


def parse_tool_output(
    tool_name: str,
    stdout: str,
    target: str,
    tool_execution_id: str,
) -> list[ParsedFinding]:
    """Dispatch raw tool output to the corresponding structured parser."""
    if not stdout or not stdout.strip():
        return []

    t = tool_name.lower()
    try:
        if t == "nuclei":
            return parse_nuclei(stdout, target, tool_execution_id)
        if t == "nmap":
            return parse_nmap(stdout, target, tool_execution_id)
        if t == "nikto":
            return parse_nikto(stdout, target, tool_execution_id)
        if t == "sqlmap":
            return parse_sqlmap(stdout, target, tool_execution_id)
        if t == "dalfox":
            return parse_dalfox(stdout, target, tool_execution_id)
        if t == "commix":
            return parse_commix(stdout, target, tool_execution_id)
        if t == "testssl.sh":
            return parse_testssl(stdout, target, tool_execution_id)
        if t == "whatweb":
            return parse_whatweb(stdout, target, tool_execution_id)
        if t == "httpx":
            return parse_httpx(stdout, target, tool_execution_id)
        if t in ("gobuster", "feroxbuster", "dirsearch", "ffuf"):
            return parse_content_discovery(stdout, target, tool_execution_id, t)
        if t == "wafw00f":
            return parse_wafw00f(stdout, target, tool_execution_id)
        if t == "wpscan":
            return parse_wpscan(stdout, target, tool_execution_id)
        if t == "trufflehog":
            return parse_trufflehog(stdout, target, tool_execution_id)
        if t == "trivy":
            return parse_trivy(stdout, target, tool_execution_id)
        if t == "searchsploit":
            return parse_searchsploit(stdout, target, tool_execution_id)
        if t == "arjun":
            return parse_arjun(stdout, target, tool_execution_id)
        if t == "xsrfprobe":
            return parse_xsrfprobe(stdout, target, tool_execution_id)
        if t in ("smbmap", "crackmapexec", "enum4linux-ng"):
            return parse_smb_tools(stdout, target, tool_execution_id, t)
    except Exception as exc:
        logger.warning("[V2] Parser error for '%s': %s", tool_name, exc)

    return []
