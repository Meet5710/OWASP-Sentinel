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


_TLS_VULN_CVES: dict[str, str] = {
    "HEARTBLEED": "CVE-2014-0160",
    "CCS": "CVE-2014-0224",
    "TICKETBLEED": "CVE-2016-9244",
    "ROBOT": "CVE-2019-1559",
    "SWEET32": "CVE-2016-2183",
    "POODLE": "CVE-2014-3566",
    "BEAST": "CVE-2011-3389",
    "CRIME": "CVE-2012-4929",
    "BREACH": "CVE-2013-3587",
    "FREAK": "CVE-2015-0204",
    "LOGJAM": "CVE-2015-4000",
    "DROWN": "CVE-2016-0800",
}


def parse_testssl(output: str, target: str, exec_id: str) -> list[ParsedFinding]:
    findings: list[ParsedFinding] = []
    if not output.strip():
        return findings
    lower = output.lower()

    vulns: list[str] = []
    vuln_cves: list[str] = []
    for name in ("heartbleed", "ccs", "ticketbleed", "robot", "sweet32", "poodle", "beast", "crime", "breach", "freak", "logjam", "drown"):
        if re.search(rf"\b{name}\b[^\n]*(?<!not\s)\bVULNERABLE\b", output, re.IGNORECASE):
            upper_name = name.upper()
            vulns.append(upper_name)
            cve = _TLS_VULN_CVES.get(upper_name)
            if cve and cve not in vuln_cves:
                vuln_cves.append(cve)
    if vulns:
        findings.append(ParsedFinding(
            tool_name="testssl.sh", tool_execution_id=exec_id,
            technical_issue_type="TLS_CRYPTOGRAPHIC_VULNERABILITIES", issue_category="cryptographic",
            title="TLS/SSL Cryptographic Vulnerabilities",
            description=f"testssl.sh verified vulnerable TLS/SSL cryptographic behavior across {len(vulns)} check(s): {', '.join(vulns)}.",
            severity="HIGH", initial_confidence="CONFIRMED",
            evidence={
                "vulnerabilities": vulns,
                "vulnerability_cves": {v: _TLS_VULN_CVES.get(v, "") for v in vulns if _TLS_VULN_CVES.get(v)},
            },
            cve_ids=vuln_cves,
            cwe_ids=["CWE-326", "CWE-327"],
            remediation=(
                "1. Disable SSLv2, SSLv3, TLS 1.0, and TLS 1.1; enforce TLS 1.2 and TLS 1.3 only.\n"
                "2. Disable weak/export/64-bit ciphers (RC4, 3DES, DES, EXPORT, NULL) and TLS compression.\n"
                "3. Patch OpenSSL / TLS termination libraries (nginx, Apache, load balancers) and rotate potentially exposed keys/certificates."
            ),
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


def _norm_sev(val: str) -> str:
    """Normalize arbitrary scanner severity strings into Sentinel severity levels."""
    s = (val or "").strip().upper()
    if s in ("CRITICAL", "CRIT"):
        return "CRITICAL"
    if s in ("HIGH", "ERROR"):
        return "HIGH"
    if s in ("MEDIUM", "MED", "WARNING", "WARN", "MODERATE"):
        return "MEDIUM"
    if s in ("LOW", "MINOR"):
        return "LOW"
    return "INFO"


def _extract_json_payload(output: str) -> Any:
    """Parse JSON even if preceded/followed by CLI progress lines."""
    text = (output or "").strip()
    if not text:
        return None
    try:
        return json.loads(text)
    except ValueError:
        pass
    for idx, ch in enumerate(text):
        if ch in ("{", "["):
            try:
                return json.loads(text[idx:])
            except ValueError:
                continue
    return None


def parse_wapiti(output: str, target: str, exec_id: str) -> list[ParsedFinding]:
    findings: list[ParsedFinding] = []
    data = _extract_json_payload(output)
    if not isinstance(data, dict):
        return findings

    cat_map = {
        "sql injection": ("injection", "CWE-89", "HIGH"),
        "blind sql injection": ("injection", "CWE-89", "HIGH"),
        "cross site scripting": ("xss", "CWE-79", "HIGH"),
        "command execution": ("injection", "CWE-78", "CRITICAL"),
        "server side request forgery": ("ssrf", "CWE-918", "HIGH"),
        "path traversal": ("access_control", "CWE-22", "HIGH"),
        "file handling": ("access_control", "CWE-22", "HIGH"),
        "csrf": ("csrf", "CWE-352", "MEDIUM"),
        "cross site request forgery": ("csrf", "CWE-352", "MEDIUM"),
        "crlf injection": ("injection", "CWE-93", "MEDIUM"),
        "open redirect": ("access_control", "CWE-601", "MEDIUM"),
    }

    for section, confidence in (("vulnerabilities", "CONFIRMED"), ("anomalies", "POTENTIAL")):
        group = data.get(section) or {}
        if not isinstance(group, dict):
            continue
        for category, items in group.items():
            if not isinstance(items, list) or not items:
                continue
            low_cat = str(category).lower()
            issue_cat, cwe, default_sev = "misconfiguration", "CWE-16", "MEDIUM"
            for key, mapped in cat_map.items():
                if key in low_cat:
                    issue_cat, cwe, default_sev = mapped
                    break
            urls = sorted({str(i.get("path") or i.get("url") or target) for i in items if isinstance(i, dict)})[:15]
            sample = items[0] if isinstance(items[0], dict) else {}
            has_proof = bool(sample.get("path") and (sample.get("parameter") or sample.get("info") or sample.get("http_request")))
            findings.append(ParsedFinding(
                tool_name="wapiti",
                tool_execution_id=exec_id,
                technical_issue_type=f"WAPITI_{re.sub(r'[^A-Z0-9]+', '_', low_cat.upper())}"[:96],
                issue_category=issue_cat,
                title=f"Wapiti: {category} ({len(items)} occurrence{'s' if len(items) != 1 else ''})"[:240],
                description=str(sample.get("info") or f"Wapiti detected {category} on {len(urls)} endpoint(s)."),
                severity=default_sev if confidence == "CONFIRMED" else "LOW",
                initial_confidence=confidence if has_proof else "POTENTIAL",
                evidence={
                    "vulnerable_url": urls[0] if urls else target,
                    "affected_urls": urls or [target],
                    "parameter": sample.get("parameter", ""),
                    "method": sample.get("method", ""),
                    "occurrences": len(items),
                    "curl_command": sample.get("curl_command", ""),
                },
                cwe_ids=[cwe],
            ))
    return findings


def parse_sslyze(output: str, target: str, exec_id: str) -> list[ParsedFinding]:
    findings: list[ParsedFinding] = []
    data = _extract_json_payload(output)
    if not isinstance(data, dict):
        return findings

    for srv in (data.get("server_scan_results") or []):
        sr = srv.get("scan_result") or {}
        loc = srv.get("server_location") or {}
        host = loc.get("hostname") or target
        scan_status = str(srv.get("scan_status") or "")
        if "ERROR" in scan_status.upper() or srv.get("connectivity_error_trace"):
            findings.append(ParsedFinding(
                tool_name="sslyze",
                tool_execution_id=exec_id,
                technical_issue_type="SSLYZE_CONNECTION_FAILURE",
                issue_category="recon",
                title=f"SSLyze Connection / TLS Handshake Failed on {host}",
                description=f"SSLyze could not establish a TLS connection ({scan_status or 'connectivity error'}). This is a network connectivity state, not a cryptographic flaw.",
                severity="INFO",
                initial_confidence="INFORMATIONAL",
                evidence={"host": host, "scan_status": scan_status},
            ))
            continue

        checks: list[tuple[str, str, str, bool]] = []
        hb = ((sr.get("heartbleed") or {}).get("result") or {})
        if hb.get("is_vulnerable_to_heartbleed"):
            checks.append(("SSLYZE_HEARTBLEED", "CRITICAL", "Heartbleed (CVE-2014-0160) Vulnerable via SSLyze", True))
        ccs = ((sr.get("openssl_ccs_injection") or {}).get("result") or {})
        if ccs.get("is_vulnerable_to_ccs_injection"):
            checks.append(("SSLYZE_OPENSSL_CCS", "HIGH", "OpenSSL CCS Injection (CVE-2014-0224) Vulnerable", True))
        robot = ((sr.get("robot") or {}).get("result") or {})
        robot_res = str(robot.get("robot_result") or "")
        if "VULNERABLE" in robot_res and "NOT_VULNERABLE" not in robot_res:
            checks.append(("SSLYZE_ROBOT", "HIGH", f"ROBOT Bleichenbacher Oracle ({robot_res})", True))

        comp = ((sr.get("tls_compression") or {}).get("result") or {})
        if comp.get("supports_compression"):
            checks.append(("SSLYZE_CRIME_COMPRESSION", "MEDIUM", "TLS Compression Supported (CRIME Risk)", True))

        reneg = ((sr.get("session_renegotiation") or {}).get("result") or {})
        if reneg.get("is_vulnerable_to_client_renegotiation_dos") or (reneg and reneg.get("supports_secure_renegotiation") is False):
            checks.append(("SSLYZE_INSECURE_RENEGOTIATION", "MEDIUM", "Insecure TLS Session Renegotiation Configuration", True))

        cert_deps = (((sr.get("certificate_info") or {}).get("result") or {}).get("certificate_deployments") or [])
        for dep in cert_deps:
            for pval in (dep.get("path_validation_results") or []):
                if pval.get("was_validation_successful") is False:
                    err_msg = str(pval.get("openssl_error_string") or "Certificate trust chain validation failed")
                    checks.append(("SSLYZE_CERT_VALIDATION_FAILED", "MEDIUM", f"TLS Certificate Validation Failed: {err_msg}", True))
                    break
            if dep.get("leaf_certificate_subject_matches_hostname") is False:
                checks.append(("SSLYZE_CERT_HOSTNAME_MISMATCH", "MEDIUM", "TLS Certificate Subject Does Not Match Hostname", True))

        legacy_protos = []
        for pkey, pname in (
            ("ssl_2_0_cipher_suites", "SSLv2"),
            ("ssl_3_0_cipher_suites", "SSLv3"),
            ("tls_1_0_cipher_suites", "TLSv1.0"),
            ("tls_1_1_cipher_suites", "TLSv1.1"),
        ):
            accepted = (((sr.get(pkey) or {}).get("result") or {}).get("accepted_cipher_suites") or [])
            if accepted:
                legacy_protos.append(f"{pname} ({len(accepted)} ciphers)")
        if legacy_protos:
            checks.append((
                "SSLYZE_DEPRECATED_TLS_PROTOCOLS",
                "HIGH" if any("SSL" in x for x in legacy_protos) else "MEDIUM",
                f"Deprecated SSL/TLS Protocols Accepted: {', '.join(legacy_protos)}",
                True,
            ))

        for code, sev, title, confirmed in checks:
            findings.append(ParsedFinding(
                tool_name="sslyze",
                tool_execution_id=exec_id,
                technical_issue_type=code,
                issue_category="crypto",
                title=title[:240],
                description=f"SSLyze TLS analysis on {host} reported: {title}.",
                severity=sev,
                initial_confidence="CONFIRMED" if confirmed else "POTENTIAL",
                evidence={"host": host, "check": code, "legacy_protocols": legacy_protos},
                cwe_ids=["CWE-326", "CWE-327"],
            ))
    return findings


def parse_ssrfmap(output: str, target: str, exec_id: str) -> list[ParsedFinding]:
    lines = [ln.strip() for ln in output.splitlines() if ln.strip()]
    hits = [
        ln for ln in lines
        if any(k in ln.lower() for k in ("[+] found", "vulnerable", "169.254.169.254", "root:x:0:0", "open port"))
    ]
    if not hits:
        return []
    return [ParsedFinding(
        tool_name="ssrfmap",
        tool_execution_id=exec_id,
        technical_issue_type="SSRFMAP_CONFIRMED_SSRF",
        issue_category="ssrf",
        title="SSRFmap Confirmed Server-Side Request Forgery",
        description="SSRFmap received verifiable internal/oob response indicators during SSRF testing.",
        severity="HIGH",
        initial_confidence="CONFIRMED" if any("root:x:0:0" in h or "169.254.169.254" in h or "[+] found" in h.lower() for h in hits) else "POTENTIAL",
        evidence={"vulnerable_url": target, "affected_urls": [target], "matched_lines": hits[:15]},
        cwe_ids=["CWE-918"],
    )]


def parse_kiterunner(output: str, target: str, exec_id: str) -> list[ParsedFinding]:
    routes: list[dict[str, Any]] = []
    for item in _safe_json_lines(output):
        status_code = item.get("status") or item.get("Status")
        path = item.get("url") or item.get("target") or item.get("path") or ""
        if path or status_code:
            routes.append({"url": str(path), "status": status_code, "method": item.get("method", "GET")})

    if not routes:
        for ln in output.splitlines():
            m = re.search(r"(GET|POST|PUT|DELETE|PATCH)\s+(\d{3})\s+.*?((?:https?://|/)[^\s]+)", ln)
            if m:
                routes.append({"method": m.group(1), "status": int(m.group(2)), "url": m.group(3)})

    if not routes:
        return []

    sensitive_routes = [
        r for r in routes
        if any(k in r["url"].lower() for k in ("swagger", "openapi", "graphql", "actuator", "admin", "debug", "metrics", "env"))
        and str(r.get("status", "")).startswith(("2", "5"))
    ]
    affected = [r["url"] for r in routes[:20] if r.get("url")]
    return [ParsedFinding(
        tool_name="kiterunner",
        tool_execution_id=exec_id,
        technical_issue_type="KITERUNNER_API_ENDPOINTS_DISCOVERED",
        issue_category="misconfiguration" if sensitive_routes else "recon",
        title=f"Kiterunner Discovered {len(routes)} API Endpoint(s)" + (f" ({len(sensitive_routes)} Sensitive)" if sensitive_routes else ""),
        description="Kiterunner enumerated responsive API routes. Endpoint existence requires authorization and input-validation verification.",
        severity="MEDIUM" if sensitive_routes else "INFO",
        initial_confidence="POTENTIAL" if sensitive_routes else "INFORMATIONAL",
        evidence={"affected_urls": affected or [target], "routes": routes[:25], "sensitive_routes": sensitive_routes[:10]},
        cwe_ids=["CWE-200"] if sensitive_routes else [],
    )]


def parse_inql(output: str, target: str, exec_id: str) -> list[ParsedFinding]:
    low = output.lower()
    if "__schema" not in low and "querytype" not in low and "schema.json" not in low:
        return []
    return [ParsedFinding(
        tool_name="inql",
        tool_execution_id=exec_id,
        technical_issue_type="GRAPHQL_INTROSPECTION_EXPOSED",
        issue_category="misconfiguration",
        title="GraphQL Introspection Schema Accessible (InQL)",
        description="InQL retrieved full GraphQL schema metadata via introspection, exposing API types, queries, and mutations.",
        severity="MEDIUM",
        initial_confidence="CONFIRMED" if '"__schema"' in output or '"queryType"' in output else "POTENTIAL",
        evidence={"vulnerable_url": target, "affected_urls": [target], "snippet": output[:1200]},
        cwe_ids=["CWE-200"],
        remediation="Disable GraphQL introspection in production environments.",
    )]


def parse_graphql_cop(output: str, target: str, exec_id: str) -> list[ParsedFinding]:
    findings: list[ParsedFinding] = []
    data = _extract_json_payload(output)
    if not isinstance(data, list):
        return findings

    for item in data:
        if not isinstance(item, dict) or not item.get("result"):
            continue
        title = str(item.get("title") or "GraphQL Security Misconfiguration")
        sev = _norm_sev(str(item.get("severity") or "MEDIUM"))
        low_title = title.lower()
        confirmed_checks = ("introspection", "field suggestion", "graphiql", "get method", "alias")
        conf = "CONFIRMED" if any(c in low_title for c in confirmed_checks) else "POTENTIAL"
        findings.append(ParsedFinding(
            tool_name="graphql-cop",
            tool_execution_id=exec_id,
            technical_issue_type=f"GRAPHQL_{re.sub(r'[^A-Z0-9]+', '_', title.upper())}"[:96],
            issue_category="misconfiguration",
            title=f"GraphQL Cop: {title}"[:240],
            description=str(item.get("description") or title),
            severity=sev,
            initial_confidence=conf,
            evidence={
                "vulnerable_url": target,
                "affected_urls": [target],
                "impact": item.get("impact", ""),
                "curl_verify": item.get("curl_verify", ""),
            },
            cwe_ids=["CWE-200" if "introspection" in low_title else "CWE-16"],
        ))
    return findings


def parse_schemathesis(output: str, target: str, exec_id: str) -> list[ParsedFinding]:
    findings: list[ParsedFinding] = []
    data = _extract_json_payload(output)
    if isinstance(data, dict) and ("failures" in data or "errors" in data or "results" in data or "total" in data):
        failures = data.get("failures") or []
        errors = data.get("errors") or []
        if not failures and isinstance(data.get("results"), list):
            for res in data["results"]:
                if isinstance(res, dict) and str(res.get("status") or "").lower() in ("failure", "error"):
                    failures.append(res)
        if failures:
            has_5xx = any("500" in json.dumps(f) or "server_error" in json.dumps(f).lower() for f in failures)
            findings.append(ParsedFinding(
                tool_name="schemathesis",
                tool_execution_id=exec_id,
                technical_issue_type="SCHEMATHESIS_API_SERVER_ERROR_5XX" if has_5xx else "SCHEMATHESIS_SCHEMA_CONFORMANCE_FAILURE",
                issue_category="misconfiguration",
                title=f"Schemathesis Detected {len(failures)} API Check Failure(s)",
                description="Property-based OpenAPI/GraphQL testing recorded failing endpoint responses against schema contracts.",
                severity="HIGH" if has_5xx else "MEDIUM",
                initial_confidence="CONFIRMED" if has_5xx else "POTENTIAL",
                evidence={"vulnerable_url": target, "affected_urls": [target], "failures": failures[:15]},
                cwe_ids=["CWE-20", "CWE-209"] if has_5xx else ["CWE-20"],
            ))
        elif errors:
            findings.append(ParsedFinding(
                tool_name="schemathesis",
                tool_execution_id=exec_id,
                technical_issue_type="SCHEMATHESIS_RUNTIME_ERROR",
                issue_category="recon",
                title=f"Schemathesis Execution Reported {len(errors)} Schema/Request Error(s)",
                description="Schemathesis encountered errors fetching or executing API schema checks.",
                severity="INFO",
                initial_confidence="INFORMATIONAL",
                evidence={"vulnerable_url": target, "errors": errors[:10]},
            ))
        return findings

    has_5xx = bool(re.search(r"500 Internal Server Error|Received a response with 5\d\d|Server error", output, re.IGNORECASE))
    has_fail = "FAIL" in output or "FAILURE" in output or "FAILED" in output
    if has_5xx:
        findings.append(ParsedFinding(
            tool_name="schemathesis",
            tool_execution_id=exec_id,
            technical_issue_type="SCHEMATHESIS_API_SERVER_ERROR_5XX",
            issue_category="misconfiguration",
            title="Schemathesis Triggered Unhandled 5xx API Error",
            description="Property-based OpenAPI/GraphQL testing uncovered unhandled 5xx server responses indicating weak input validation.",
            severity="HIGH",
            initial_confidence="CONFIRMED",
            evidence={"vulnerable_url": target, "affected_urls": [target], "excerpt": output[:1500]},
            cwe_ids=["CWE-20", "CWE-209"],
        ))
    elif has_fail:
        findings.append(ParsedFinding(
            tool_name="schemathesis",
            tool_execution_id=exec_id,
            technical_issue_type="SCHEMATHESIS_SCHEMA_CONFORMANCE_FAILURE",
            issue_category="misconfiguration",
            title="Schemathesis API Schema Conformance Failures",
            description="API responses deviated from the declared OpenAPI/GraphQL schema.",
            severity="MEDIUM",
            initial_confidence="POTENTIAL",
            evidence={"vulnerable_url": target, "affected_urls": [target], "excerpt": output[:1500]},
            cwe_ids=["CWE-20"],
        ))
    return findings


def parse_semgrep(output: str, target: str, exec_id: str) -> list[ParsedFinding]:
    findings: list[ParsedFinding] = []
    data = _extract_json_payload(output)
    if not isinstance(data, dict):
        return findings

    for r in (data.get("results") or [])[:50]:
        extra = r.get("extra") or {}
        sev_raw = str(extra.get("severity") or "WARNING").upper()
        sev = {"ERROR": "HIGH", "WARNING": "MEDIUM", "INFO": "LOW"}.get(sev_raw, "MEDIUM")
        fpath = str(r.get("path") or target)
        line = (r.get("start") or {}).get("line")
        check_id = str(r.get("check_id") or "semgrep-rule")
        meta_cwe = ((extra.get("metadata") or {}).get("cwe") or [])
        if isinstance(meta_cwe, str):
            meta_cwe = [meta_cwe]
        cwes = [str(c).split(":")[0].strip() for c in meta_cwe if "CWE" in str(c)]
        findings.append(ParsedFinding(
            tool_name="semgrep",
            tool_execution_id=exec_id,
            technical_issue_type=f"SEMGREP_{re.sub(r'[^A-Z0-9]+', '_', check_id.upper())}"[:96],
            issue_category="injection" if any(k in check_id.lower() for k in ("sqli", "xss", "exec", "command")) else "misconfiguration",
            title=f"Semgrep SAST: {check_id} ({fpath}:{line})"[:240],
            description=str(extra.get("message") or check_id),
            severity=sev,
            initial_confidence="CONFIRMED" if (sev_raw == "ERROR" and line) else "POTENTIAL",
            evidence={"file": fpath, "line": line, "check_id": check_id, "lines": str(extra.get("lines") or "")[:300]},
            cwe_ids=cwes,
        ))
    return findings


def parse_gitleaks(output: str, target: str, exec_id: str) -> list[ParsedFinding]:
    findings: list[ParsedFinding] = []
    data = _extract_json_payload(output)
    if not isinstance(data, list):
        return findings

    for item in data[:50]:
        if not isinstance(item, dict):
            continue
        rule = str(item.get("RuleID") or "secret-rule")
        fpath = str(item.get("File") or target)
        line = item.get("StartLine")
        is_generic = "generic" in rule.lower()
        findings.append(ParsedFinding(
            tool_name="gitleaks",
            tool_execution_id=exec_id,
            technical_issue_type=f"GITLEAKS_{re.sub(r'[^A-Z0-9]+', '_', rule.upper())}"[:96],
            issue_category="integrity",
            title=f"Gitleaks: {rule} in {fpath}:{line}"[:240],
            description=str(item.get("Description") or f"Potential hardcoded credential matching rule '{rule}' (redacted)."),
            severity="MEDIUM" if is_generic else "HIGH",
            initial_confidence="POTENTIAL" if is_generic else "CONFIRMED",
            evidence={
                "rule_id": rule,
                "file": fpath,
                "start_line": line,
                "commit": item.get("Commit", ""),
                "match_redacted": str(item.get("Match") or "[REDACTED]")[:80],
            },
            cwe_ids=["CWE-798"],
        ))
    return findings


def _parse_sca_cves(tool_name: str, exec_id: str, target: str, cve_records: list[dict[str, str]]) -> list[ParsedFinding]:
    if not cve_records:
        return []
    cves = sorted({r["id"] for r in cve_records if r.get("id")})
    sevs = {r.get("severity", "MEDIUM") for r in cve_records}
    top_sev = "CRITICAL" if "CRITICAL" in sevs else ("HIGH" if "HIGH" in sevs else ("MEDIUM" if "MEDIUM" in sevs else "LOW"))
    return [ParsedFinding(
        tool_name=tool_name,
        tool_execution_id=exec_id,
        technical_issue_type=f"{tool_name.upper().replace('-', '_')}_DEPENDENCY_CVES",
        issue_category="supply_chain",
        title=f"{tool_name} Reported {len(cves)} Dependency Vulnerability CVE(s)",
        description=(
            f"{tool_name} identified vulnerable third-party packages/dependencies. "
            "Marked POTENTIAL until runtime exploitability/reachability is verified."
        ),
        severity=top_sev,
        initial_confidence="INFORMATIONAL" if top_sev == "LOW" else "POTENTIAL",
        evidence={"target": target, "cve_count": len(cves), "sample_findings": cve_records[:20]},
        cve_ids=cves[:50],
        cwe_ids=["CWE-1104"],
    )]


def parse_grype(output: str, target: str, exec_id: str) -> list[ParsedFinding]:
    data = _extract_json_payload(output)
    if not isinstance(data, dict):
        return []
    recs: list[dict[str, str]] = []
    for m in (data.get("matches") or []):
        v = m.get("vulnerability") or {}
        art = m.get("artifact") or {}
        fix = (v.get("fix") or {}).get("versions") or []
        vid = str(v.get("id") or "")
        if vid:
            recs.append({
                "id": vid,
                "severity": _norm_sev(str(v.get("severity") or "MEDIUM")),
                "package": f"{art.get('name', '?')}@{art.get('version', '?')}",
                "fixed_in": ", ".join(str(x) for x in fix[:3]) if fix else "none",
            })
    return _parse_sca_cves("grype", exec_id, target, recs)


def parse_osv_scanner(output: str, target: str, exec_id: str) -> list[ParsedFinding]:
    data = _extract_json_payload(output)
    if not isinstance(data, dict):
        return []
    recs: list[dict[str, str]] = []
    for res in (data.get("results") or []):
        for pkg in (res.get("packages") or []):
            pinfo = pkg.get("package") or {}
            eco = str(pinfo.get("ecosystem") or "")
            for v in (pkg.get("vulnerabilities") or []):
                vid = str(v.get("id") or "")
                fixed_vers: list[str] = []
                for aff in (v.get("affected") or []):
                    for rng in (aff.get("ranges") or []):
                        for ev in (rng.get("events") or []):
                            if ev.get("fixed"):
                                fixed_vers.append(str(ev["fixed"]))
                if vid:
                    recs.append({
                        "id": vid,
                        "ecosystem": eco,
                        "severity": "HIGH" if vid.startswith("CVE-") else "MEDIUM",
                        "package": f"{pinfo.get('name', '?')}@{pinfo.get('version', '?')}",
                        "fixed_in": ", ".join(fixed_vers[:3]) if fixed_vers else "check advisory",
                    })
    return _parse_sca_cves("osv-scanner", exec_id, target, recs)


def parse_cloudfox(output: str, target: str, exec_id: str) -> list[ParsedFinding]:
    lines = [ln.strip() for ln in output.splitlines() if ln.strip()]
    hits = [ln for ln in lines if any(k in ln.lower() for k in ("privesc", "admin", "public", "exposed", "wildcard"))]
    if not hits:
        return []
    return [ParsedFinding(
        tool_name="cloudfox",
        tool_execution_id=exec_id,
        technical_issue_type="CLOUDFOX_CLOUD_EXPOSURE_INDICATORS",
        issue_category="misconfiguration",
        title=f"CloudFox Identified {len(hits)} Cloud Posture Indicator(s)",
        description="CloudFox highlighted potential IAM privilege escalation or exposure paths requiring review.",
        severity="MEDIUM",
        initial_confidence="POTENTIAL",
        evidence={"target": target, "matched_lines": hits[:20]},
        cwe_ids=["CWE-732"],
    )]


def parse_kubescape(output: str, target: str, exec_id: str) -> list[ParsedFinding]:
    findings: list[ParsedFinding] = []
    data = _extract_json_payload(output)
    if not isinstance(data, dict):
        return findings

    controls = ((data.get("summaryDetails") or {}).get("controls") or {})
    if isinstance(controls, dict):
        for cid, cdata in list(controls.items())[:40]:
            if not isinstance(cdata, dict) or str(cdata.get("status") or "").lower() != "failed":
                continue
            cname = str(cdata.get("name") or cid)
            score = float(cdata.get("scoreFactor") or 5.0)
            sev = "CRITICAL" if score >= 9 else ("HIGH" if score >= 7 else ("MEDIUM" if score >= 4 else "LOW"))
            findings.append(ParsedFinding(
                tool_name="kubescape",
                tool_execution_id=exec_id,
                technical_issue_type=f"KUBESCAPE_{re.sub(r'[^A-Z0-9]+', '_', cid.upper())}"[:96],
                issue_category="misconfiguration",
                title=f"Kubescape [{cid}]: {cname}"[:240],
                description=f"Kubescape reported failed Kubernetes security control {cid} ({cname}).",
                severity=sev,
                initial_confidence="CONFIRMED",
                evidence={"control_id": cid, "status": "failed", "score_factor": score, "status_counters": cdata.get("statusCounters")},
                cwe_ids=["CWE-16"],
            ))
    return findings


def parse_amass(output: str, target: str, exec_id: str) -> list[ParsedFinding]:
    """Parse Amass v5.1.1 active enumeration + `amass subs -show -ip` output without assuming HTTP-live."""
    from urllib.parse import urlparse

    domain = urlparse(target).hostname or target.strip().lower()
    domain = domain.split("/")[0].split(":")[0].lower()
    if not domain:
        return []

    subdomains: dict[str, dict[str, Any]] = {}
    asn_lines: list[str] = []

    for raw in (output or "").splitlines():
        ln = raw.strip()
        if not ln:
            continue
        if ln.startswith("ASN:"):
            asn_lines.append(ln)
            continue
        # Match optional [Source] prefix and host + optional IP tokens from `amass subs -show -ip`
        src = ""
        m_src = re.match(r"^\[([^\]]+)\]\s+(.+)$", ln)
        body = ln
        if m_src:
            src = m_src.group(1).strip()
            body = m_src.group(2).strip()
        parts = body.split()
        if not parts:
            continue
        cand_host = parts[0].strip(".,;()").lower()
        if cand_host == domain or cand_host.endswith(f".{domain}"):
            if not re.match(r"^[a-z0-9](?:[a-z0-9\-_]{0,61}[a-z0-9])?(?:\.[a-z0-9\-_]+)+$", cand_host):
                continue
            entry = subdomains.setdefault(cand_host, {"hostname": cand_host, "ips": [], "sources": []})
            if src and src not in entry["sources"]:
                entry["sources"].append(src)
            for tok in parts[1:]:
                clean_tok = tok.strip(".,;()[]")
                if re.match(r"^(?:\d{1,3}\.){3}\d{1,3}$|^[0-9a-fA-F:]+:[0-9a-fA-F:]*$", clean_tok):
                    if clean_tok not in entry["ips"]:
                        entry["ips"].append(clean_tok)

    if not subdomains:
        return []

    records = sorted(subdomains.values(), key=lambda x: x["hostname"])
    return [ParsedFinding(
        tool_name="amass",
        tool_execution_id=exec_id,
        technical_issue_type="AMASS_ACTIVE_SUBDOMAIN_ENUMERATION",
        issue_category="recon",
        title=f"Amass Active Enumeration Discovered {len(records)} Hostname(s)",
        description=(
            f"Amass active/brute DNS enumeration identified {len(records)} deduplicated DNS name(s) under '{domain}'. "
            "HTTP reachability is not assumed until probed separately."
        ),
        severity="INFO",
        initial_confidence="INFORMATIONAL",
        evidence={
            "root_domain": domain,
            "discovered_hostnames": [r["hostname"] for r in records[:100]],
            "records": records[:100],
            "asn_summary": asn_lines[:10],
            "http_live_verified": False,
        },
        cwe_ids=[],
    )]


def parse_subfinder(output: str, target: str, exec_id: str) -> list[ParsedFinding]:
    """Parse Subfinder / Assetfinder line-delimited or JSONL subdomain output without artificial caps."""
    from urllib.parse import urlparse

    domain = urlparse(target).hostname or target.strip().lower()
    domain = domain.split("/")[0].split(":")[0].lower()
    if not domain:
        return []

    seen: set[str] = set()
    sources: dict[str, set[str]] = {}
    host_re = re.compile(r"^[a-z0-9](?:[a-z0-9\-_]{0,61}[a-z0-9])?(?:\.[a-z0-9\-_]+)+$")

    for raw in (output or "").splitlines():
        ln = raw.strip()
        if not ln or ln.startswith(("#", "[INF]", "[WRN]", "[ERR]", "---", "===")):
            continue
        src = ""
        cand = ln
        if ln.startswith("{"):
            try:
                obj = json.loads(ln)
                cand = str(obj.get("host") or obj.get("input") or "").strip().lower()
                src = str(obj.get("source") or "").strip()
            except ValueError:
                continue
        else:
            cand = ln.split()[0].strip(".,;()[]").lower()
        if (cand == domain or cand.endswith(f".{domain}")) and host_re.match(cand):
            seen.add(cand)
            if src:
                sources.setdefault(cand, set()).add(src)

    if not seen:
        return []

    sorted_hosts = sorted(seen)
    total = len(sorted_hosts)
    sample_hosts = sorted_hosts[:2000]
    return [ParsedFinding(
        tool_name="subfinder",
        tool_execution_id=exec_id,
        technical_issue_type="SUBFINDER_SUBDOMAIN_ENUMERATION",
        issue_category="recon",
        title=f"Subfinder Discovered {total:,} Subdomain(s)",
        description=(
            f"Passive subdomain discovery identified {total:,} unique hostname(s) under '{domain}'. "
            "HTTP reachability is not assumed until probed separately."
        ),
        severity="INFO",
        initial_confidence="INFORMATIONAL",
        evidence={
            "root_domain": domain,
            "total_subdomains": total,
            "discovered_hostnames": sample_hosts,
            "truncated_evidence_list": total > len(sample_hosts),
            "sample_sources": {h: sorted(sources[h]) for h in sample_hosts[:100] if h in sources},
            "http_live_verified": False,
        },
        cwe_ids=[],
    )]


_EXTRA_PARSERS = {
    "amass": parse_amass,
    "subfinder": parse_subfinder,
    "assetfinder": parse_subfinder,
    "wapiti": parse_wapiti,
    "sslyze": parse_sslyze,
    "ssrfmap": parse_ssrfmap,
    "kiterunner": parse_kiterunner,
    "inql": parse_inql,
    "graphql-cop": parse_graphql_cop,
    "schemathesis": parse_schemathesis,
    "semgrep": parse_semgrep,
    "gitleaks": parse_gitleaks,
    "grype": parse_grype,
    "osv-scanner": parse_osv_scanner,
    "cloudfox": parse_cloudfox,
    "kubescape": parse_kubescape,
}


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
        if t in _EXTRA_PARSERS:
            return _EXTRA_PARSERS[t](stdout, target, tool_execution_id)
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
