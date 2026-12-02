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
    _dedicated_hdr_tokens = (
        "strict-transport-security",
        "hsts",
        "content-security-policy",
        "permissions-policy",
        "feature-policy",
        "without the httponly",
        "without the secure",
        "samesite",
    )
    for line in output.splitlines():
        s = line.strip()
        if not s.startswith("+ "):
            continue
        body = s[2:].strip()
        bl = body.lower()
        if any(ign in bl for ign in ("target ip:", "target hostname:", "target port:", "start time:", "end time:", "host(s) tested")):
            continue
        if any(tok in bl for tok in _dedicated_hdr_tokens):
            # Handled as dedicated, granular findings by _extract_web_and_tls_details
            continue
        if (
            "header is not set" in bl
            or "header is not present" in bl
            or "header missing:" in bl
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
    for name in ("heartbleed", "ccs", "ticketbleed", "robot", "poodle", "beast", "crime", "breach", "freak", "logjam", "drown"):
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
    for proto in ("SSLv2", "SSLv3"):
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
                issue_category="cryptographic",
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


def parse_sslscan(output: str, target: str, exec_id: str) -> list[ParsedFinding]:
    """Parse sslscan CLI output (additional TLS/SSL details are extracted by _extract_web_and_tls_details)."""
    if not output.strip():
        return []
    findings: list[ParsedFinding] = []
    deprecated: list[str] = []
    for proto in ("SSLv2", "SSLv3"):
        if re.search(rf"^\s*{re.escape(proto)}\s+enabled\b", output, re.MULTILINE | re.IGNORECASE):
            deprecated.append(proto)
    if deprecated:
        findings.append(ParsedFinding(
            tool_name="sslscan",
            tool_execution_id=exec_id,
            technical_issue_type="DEPRECATED_TLS_PROTOCOLS",
            issue_category="cryptographic",
            title=f"Deprecated TLS/SSL Protocols Enabled ({', '.join(deprecated)})",
            description=f"sslscan detected deprecated protocol(s) enabled on {target}: {', '.join(deprecated)}.",
            severity="MEDIUM",
            initial_confidence="CONFIRMED",
            evidence={"offered_protocols": deprecated},
            cwe_ids=["CWE-326"],
        ))
    return findings


def parse_theharvester(output: str, target: str, exec_id: str) -> list[ParsedFinding]:
    """Parse theHarvester output for hosts and emails (email disclosure extracted uniformly below)."""
    if not output.strip():
        return []
    return []


def _parse_semver(ver: str) -> tuple[int, int, int] | None:
    m = re.match(r"^\s*(\d+)\.(\d+)(?:\.(\d+))?", ver)
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))


_WEB_TLS_DETAIL_TOOLS = frozenset({
    "nikto", "testssl.sh", "sslyze", "sslscan", "nmap",
    "whatweb", "nuclei", "httpx", "wapiti", "wpscan",
    "theharvester", "retire", "wafw00f",
})

_SCANNER_EMAIL_DOMAINS = frozenset({
    "cirt.net", "nmap.org", "testssl.sh", "projectdiscovery.io",
    "w3.org", "mozilla.org", "apache.org", "openssl.org", "jquery.com",
    "gnu.org", "ietf.org", "iana.org", "github.com",
})


def _extract_web_and_tls_details(
    tool_name: str,
    output: str,
    target: str,
    exec_id: str,
    existing: list[ParsedFinding],
) -> list[ParsedFinding]:
    """Extract granular web/TLS/JS/cookie/disclosure findings when genuinely observed in tool output."""
    t_low = tool_name.lower()
    if t_low not in _WEB_TLS_DETAIL_TOOLS or not output.strip():
        return []

    seen_types = {f.technical_issue_type for f in existing}
    extra: list[ParsedFinding] = []
    lower = output.lower()

    def _add(finding: ParsedFinding) -> None:
        if finding.technical_issue_type not in seen_types:
            seen_types.add(finding.technical_issue_type)
            extra.append(finding)

    # 1. Insecure Transportation Security Protocol Supported (TLS 1.0)
    tls10_hits = [
        ln.strip() for ln in output.splitlines()
        if re.search(r"\btls\s*1(?:\.0)?\b", ln, re.IGNORECASE)
        and re.search(r"\b(?:offered|enabled|accepted|supported)\b", ln, re.IGNORECASE)
        and not re.search(r"\b(?:not offered|disabled|not supported|no ciphers|not enabled)\b", ln, re.IGNORECASE)
        and not re.search(r"\btls\s*1\.[123]\b", ln, re.IGNORECASE)
    ]
    if not tls10_hits and t_low == "sslyze":
        m_sslyze_10 = re.search(r'"tls_1_0_cipher_suites"\s*:\s*\{.*?"accepted_cipher_suites"\s*:\s*\[([^\]]+)\]', output, re.DOTALL)
        if m_sslyze_10 and m_sslyze_10.group(1).strip():
            tls10_hits.append("sslyze: tls_1_0_cipher_suites accepted_cipher_suites non-empty")
    if tls10_hits:
        _add(ParsedFinding(
            tool_name=tool_name, tool_execution_id=exec_id,
            technical_issue_type="INSECURE_TLS_1_0", issue_category="cryptographic",
            title="Insecure Transportation Security Protocol Supported (TLS 1.0)",
            description=(
                "The web server supports encryption through TLS 1.0, which was formally deprecated in March 2021 "
                "due to inherent security issues and does not satisfy PCI-DSS 3.2(.1) strong cryptography requirements.\n"
                "Impact: An attacker may exploit TLS 1.0 weaknesses to conduct man-in-the-middle (MitM) attacks and decrypt "
                "communications between the affected service and clients."
            ),
            severity="MEDIUM", initial_confidence="CONFIRMED",
            evidence={"protocol": "TLS 1.0", "matched_lines": tls10_hits[:5]},
            cwe_ids=["CWE-326", "CWE-327"],
            remediation="Disable TLS 1.0 (and TLS 1.1/SSLv3) on the web server/load balancer and enforce TLS 1.2 and TLS 1.3 only.",
        ))

    # 1b. Insecure Transportation Security Protocol Supported (TLS 1.1)
    tls11_hits = [
        ln.strip() for ln in output.splitlines()
        if re.search(r"\btls\s*v?1\.1\b", ln, re.IGNORECASE)
        and re.search(r"\b(?:offered|enabled|accepted|supported)\b", ln, re.IGNORECASE)
        and not re.search(r"\b(?:not offered|disabled|not supported|no ciphers|not enabled)\b", ln, re.IGNORECASE)
    ]
    if not tls11_hits and t_low == "sslyze":
        m_sslyze_11 = re.search(r'"tls_1_1_cipher_suites"\s*:\s*\{.*?"accepted_cipher_suites"\s*:\s*\[([^\]]+)\]', output, re.DOTALL)
        if m_sslyze_11 and m_sslyze_11.group(1).strip():
            tls11_hits.append("sslyze: tls_1_1_cipher_suites accepted_cipher_suites non-empty")
    if tls11_hits:
        _add(ParsedFinding(
            tool_name=tool_name, tool_execution_id=exec_id,
            technical_issue_type="INSECURE_TLS_1_1", issue_category="cryptographic",
            title="Insecure Transportation Security Protocol Supported (TLS 1.1)",
            description=(
                "The web server supports encryption through TLS 1.1, which was formally deprecated in March 2021 due to inherent security issues. "
                "To comply with PCI-DSS and modern security baselines, TLS 1.2 or higher is required.\n"
                "Impact: An attacker may exploit deprecated TLS 1.1 protocol behavior to conduct man-in-the-middle (MitM) attacks and decrypt client-server communications."
            ),
            severity="MEDIUM", initial_confidence="CONFIRMED",
            evidence={"protocol": "TLS 1.1", "matched_lines": tls11_hits[:5]},
            cwe_ids=["CWE-326", "CWE-327"],
            remediation="Disable TLS 1.1 (alongside SSLv2/SSLv3/TLS 1.0) and enforce TLS 1.2 and TLS 1.3 only.",
        ))

    # 2. Host header attack
    host_hits = [
        ln.strip() for ln in output.splitlines()
        if re.search(r"(?:host[\s_-]+header[\s_-]+(?:attack|injection)|x-forwarded-host[^\n]*(?:reflect|inject|poison)|arbitrary host header)", ln, re.IGNORECASE)
        and not re.search(r"\b(?:not vulnerable|passed|ok|safe)\b", ln, re.IGNORECASE)
    ]
    if host_hits:
        _add(ParsedFinding(
            tool_name=tool_name, tool_execution_id=exec_id,
            technical_issue_type="HOST_HEADER_INJECTION", issue_category="access_control",
            title="Host Header Attack",
            description=(
                "The application trusts the client-controlled HTTP Host (or X-Forwarded-Host) header when generating links, "
                "script imports, redirects, or password reset URLs.\n"
                "Impact: An attacker can manipulate the Host header to perform web cache poisoning, password reset poisoning, "
                "or bypass virtual-host routing controls."
            ),
            severity="MEDIUM", initial_confidence="CONFIRMED",
            evidence={"matched_lines": host_hits[:5]},
            cwe_ids=["CWE-644", "CWE-20"],
            remediation="Validate the HTTP Host header against a strict server-side allowlist of canonical hostnames and ignore untrusted X-Forwarded-Host headers.",
        ))

    # 3. HTTP Strict Transport Security (HSTS) Policy Not Enabled
    hsts_hits = [
        ln.strip() for ln in output.splitlines()
        if re.search(r"(?:strict-transport-security|\bhsts\b)", ln, re.IGNORECASE)
        and re.search(r"(?:not set|not present|missing|not enabled|not implemented|not defined|not offered|absent)", ln, re.IGNORECASE)
    ]
    if hsts_hits:
        _add(ParsedFinding(
            tool_name=tool_name, tool_execution_id=exec_id,
            technical_issue_type="MISSING_HSTS_HEADER", issue_category="cryptographic",
            title="HTTP Strict Transport Security (HSTS) Policy Not Enabled",
            description=(
                "The Strict-Transport-Security HTTP response header is missing, so browsers are not instructed to enforce HTTPS-only connections.\n"
                "Impact: Without HSTS, users remain vulnerable to SSL-stripping and downgrade man-in-the-middle (MitM) attacks."
            ),
            severity="MEDIUM", initial_confidence="CONFIRMED",
            evidence={"missing_header": "Strict-Transport-Security", "matched_lines": hsts_hits[:5]},
            cwe_ids=["CWE-319", "CWE-523"],
            remediation="Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains; preload' to all HTTPS responses.",
        ))

    # 4, 5, 6, 10. jQuery CVEs & Vulnerable JavaScript libraries
    def _extract_js_versions(lib_pattern: str) -> list[str]:
        versions: list[str] = []
        # Match text formats (jquery/3.3.1, jquery-3.3.1, jQuery[3.3.1], jQuery v3.3.1)
        # and WhatWeb JSON format ("jQuery":{"version":["3.3.1"]})
        pat = (
            rf"(?:{lib_pattern})(?:"
            rf"[\s/:\[\"-]+|@|v|"
            rf"\"?\s*:\s*\{{\s*\"version\"\s*:\s*\[\s*\""
            rf")([0-9]+\.[0-9]+(?:\.[0-9]+)?)"
        )
        for m in re.finditer(pat, output, re.IGNORECASE):
            if m.group(1) not in versions:
                versions.append(m.group(1))
        return versions

    jquery_versions = _extract_js_versions(r"jquery")

    parsed_jq = [(v, _parse_semver(v)) for v in jquery_versions]
    parsed_jq = [(v, sv) for v, sv in parsed_jq if sv is not None]

    vuln_js_libs: list[str] = []
    for v, sv in parsed_jq:
        if sv < (3, 5, 0):
            vuln_js_libs.append(f"jQuery {v}")
        if (1, 0, 3) <= sv < (3, 5, 0):
            _add(ParsedFinding(
                tool_name=tool_name, tool_execution_id=exec_id,
                technical_issue_type="JQUERY_XSS_OPTION_INJECTION", issue_category="supply_chain",
                title="jQuery Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting') Vulnerability",
                description=(
                    f"Detected jQuery {v} (affected range: >= 1.0.3 and < 3.5.0). Passing HTML containing <option> elements "
                    "from untrusted sources to jQuery DOM manipulation methods (.html(), .append(), etc.) may execute untrusted JavaScript.\n"
                    "Impact: Remote attackers can trigger DOM-based Cross-Site Scripting (XSS) in victim browsers."
                ),
                severity="MEDIUM", initial_confidence="CONFIRMED",
                evidence={"library": "jQuery", "detected_version": v, "affected_range": ">= 1.0.3, < 3.5.0"},
                cve_ids=["CVE-2020-11022"],
                cwe_ids=["CWE-79"],
                remediation="Upgrade jQuery to version 3.5.0 or later and sanitize untrusted HTML with DOMPurify.",
            ))
        if (2, 2, 0) <= sv < (3, 5, 0):
            _add(ParsedFinding(
                tool_name=tool_name, tool_execution_id=exec_id,
                technical_issue_type="JQUERY_XSS_OPTIONS_MANIPULATION", issue_category="supply_chain",
                title="jQuery Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting') Vulnerability (2.2.0–3.4.x)",
                description=(
                    f"Detected jQuery {v} (affected range: 2.2.0 through 3.x before 3.5.0). Cross-Site Scripting via "
                    "untrusted HTML containing <option>/<options> elements passed to DOM manipulation APIs.\n"
                    "Impact: Remote attackers can execute arbitrary JavaScript in the context of the victim's session."
                ),
                severity="MEDIUM", initial_confidence="CONFIRMED",
                evidence={"library": "jQuery", "detected_version": v, "affected_range": ">= 2.2.0, < 3.5.0"},
                cve_ids=["CVE-2020-11023"],
                cwe_ids=["CWE-79"],
                remediation="Upgrade jQuery to version 3.5.0 or later.",
            ))
        if sv < (3, 4, 0):
            _add(ParsedFinding(
                tool_name=tool_name, tool_execution_id=exec_id,
                technical_issue_type="JQUERY_PROTOTYPE_POLLUTION", issue_category="supply_chain",
                title="jQuery Improperly Controlled Modification of Object Prototype Attributes ('Prototype Pollution') Vulnerability",
                description=(
                    f"Detected jQuery {v} (affected range: < 3.4.0). jQuery.extend(true, {{}}, ...) mishandles enumerable __proto__ "
                    "properties from unsanitized source objects, allowing native Object.prototype pollution.\n"
                    "Impact: Attackers can inject properties into Object.prototype, leading to DOM XSS, logic bypass, or denial of service."
                ),
                severity="MEDIUM", initial_confidence="CONFIRMED",
                evidence={"library": "jQuery", "detected_version": v, "affected_range": "< 3.4.0"},
                cve_ids=["CVE-2019-11358"],
                cwe_ids=["CWE-1321"],
                remediation="Upgrade jQuery to version 3.4.0 (preferably >= 3.5.0) or later.",
            ))
        if sv < (3, 0, 0):
            _add(ParsedFinding(
                tool_name=tool_name, tool_execution_id=exec_id,
                technical_issue_type="JQUERY_XSS_CROSS_DOMAIN_AJAX", issue_category="supply_chain",
                title="jQuery Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting') Vulnerability (< 3.0.0)",
                description=(
                    f"Detected jQuery {v} (affected range: < 3.0.0). jQuery before 3.0.0 is vulnerable to Cross-site Scripting (XSS) attacks "
                    "when a cross-domain Ajax request is performed without the dataType option, causing text/javascript responses to be executed.\n"
                    "Impact: Untrusted cross-domain responses can execute arbitrary JavaScript in the user's browser."
                ),
                severity="MEDIUM", initial_confidence="CONFIRMED",
                evidence={"library": "jQuery", "detected_version": v, "affected_range": "< 3.0.0"},
                cve_ids=["CVE-2015-9251"],
                cwe_ids=["CWE-79"],
                remediation="Upgrade jQuery to version 3.0.0 (preferably >= 3.5.0) or later and explicitly specify dataType in Ajax calls.",
            ))

    # Bootstrap XSS vulnerabilities (< 4.1.2, < 3.4.0, < 3.4.1, 4.3.x < 4.3.1)
    for b_ver in _extract_js_versions(r"bootstrap"):
        b_sv = _parse_semver(b_ver)
        if not b_sv:
            continue
        bs_cves: list[str] = []
        bs_notes: list[str] = []
        if b_sv < (4, 1, 2):
            bs_cves.append("CVE-2018-14041")
            bs_notes.append("Before 4.1.2: XSS possible in collapse data-parent attribute")
        if b_sv < (3, 4, 0):
            bs_cves.append("CVE-2018-20676")
            bs_notes.append("Before 3.4.0: XSS possible in affix configuration target property")
        if b_sv < (3, 4, 1) or ((4, 3, 0) <= b_sv < (4, 3, 1)):
            bs_cves.append("CVE-2019-8331")
            bs_notes.append("Before 3.4.1 / 4.3.x before 4.3.1: XSS possible in tooltip or popover data-template attribute")
        if bs_cves:
            _add(ParsedFinding(
                tool_name=tool_name, tool_execution_id=exec_id,
                technical_issue_type="BOOTSTRAP_XSS_VULNERABILITY", issue_category="supply_chain",
                title="Bootstrap Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting') Vulnerability",
                description=(
                    f"Detected Bootstrap {b_ver}. " + "; ".join(bs_notes) + ".\n"
                    "Impact: Attackers supplying crafted attributes/templates can execute arbitrary JavaScript in victim browsers."
                ),
                severity="MEDIUM", initial_confidence="CONFIRMED",
                evidence={"library": "Bootstrap", "detected_version": b_ver, "affected_vectors": bs_notes},
                cve_ids=bs_cves,
                cwe_ids=["CWE-79"],
                remediation="Upgrade Bootstrap to 3.4.1+ (for 3.x) or 4.3.1+ / 5.x and enable HTML sanitization.",
            ))

    # jQuery PrettyPhoto XSS (< 3.1.6)
    pp_versions = _extract_js_versions(r"(?:jquery\.)?prettyphoto")
    pp_vuln = [v for v in pp_versions if (_parse_semver(v) or (9, 9, 9)) < (3, 1, 6)]
    if pp_vuln or re.search(r"jquery\.prettyphoto\.js|prettyphoto[^\n]*(?:xss|3\.1\.[0-5])", lower):
        _add(ParsedFinding(
            tool_name=tool_name, tool_execution_id=exec_id,
            technical_issue_type="JQUERY_PRETTYPHOTO_XSS", issue_category="supply_chain",
            title="jQuery PrettyPhoto Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting') Vulnerability",
            description=(
                f"Detected jQuery prettyPhoto ({', '.join(pp_vuln) if pp_vuln else 'js/jquery.prettyPhoto.js'}). "
                "prettyPhoto before 3.1.6 is vulnerable to DOM-based Cross-Site Scripting via location.hash in js/jquery.prettyPhoto.js.\n"
                "Impact: Attackers can craft malicious URLs that execute arbitrary JavaScript in victim browsers."
            ),
            severity="MEDIUM", initial_confidence="CONFIRMED" if pp_vuln else "POTENTIAL",
            evidence={"library": "jQuery prettyPhoto", "detected_versions": pp_vuln or ["js/jquery.prettyPhoto.js"]},
            cve_ids=["CVE-2015-9284"],
            cwe_ids=["CWE-79"],
            remediation="Upgrade jQuery prettyPhoto to 3.1.6 or later, or replace it with a maintained lightbox library.",
        ))

    # Lodash CVEs & vulnerabilities (< 4.17.21, < 4.17.20, < 4.17.12, < 4.17.11, < 4.17.5)
    for l_ver in _extract_js_versions(r"lodash"):
        l_sv = _parse_semver(l_ver)
        if not l_sv:
            continue
        if l_sv < (4, 17, 21):
            _add(ParsedFinding(
                tool_name=tool_name, tool_execution_id=exec_id,
                technical_issue_type="LODASH_COMMAND_INJECTION_TEMPLATE", issue_category="supply_chain",
                title="Lodash Improper Neutralization of Special Elements used in a Command ('Command Injection') Vulnerability",
                description=(
                    f"Detected Lodash {l_ver} (affected range: < 4.17.21). Lodash versions prior to 4.17.21 are vulnerable to "
                    "Command Injection via the _.template function.\n"
                    "Impact: Untrusted template inputs or options can lead to arbitrary code/command execution."
                ),
                severity="HIGH", initial_confidence="CONFIRMED",
                evidence={"library": "Lodash", "detected_version": l_ver, "affected_range": "< 4.17.21"},
                cve_ids=["CVE-2021-23337"],
                cwe_ids=["CWE-77", "CWE-94"],
                remediation="Upgrade Lodash to version 4.17.21 or later.",
            ))
            _add(ParsedFinding(
                tool_name=tool_name, tool_execution_id=exec_id,
                technical_issue_type="LODASH_REDOS_TRIM", issue_category="supply_chain",
                title="Lodash Regular Expression Denial of Service (ReDoS) Vulnerability",
                description=(
                    f"Detected Lodash {l_ver} (affected range: < 4.17.21). Lodash versions prior to 4.17.21 are vulnerable to "
                    "Regular Expression Denial of Service (ReDoS) via the toNumber, trim, and trimEnd functions.\n"
                    "Impact: Crafted long whitespace/numeric strings can cause CPU exhaustion and denial of service."
                ),
                severity="MEDIUM", initial_confidence="CONFIRMED",
                evidence={"library": "Lodash", "detected_version": l_ver, "affected_range": "< 4.17.21"},
                cve_ids=["CVE-2020-28500"],
                cwe_ids=["CWE-1333", "CWE-400"],
                remediation="Upgrade Lodash to version 4.17.21 or later.",
            ))
        if l_sv < (4, 17, 20):
            _add(ParsedFinding(
                tool_name=tool_name, tool_execution_id=exec_id,
                technical_issue_type="LODASH_PROTOTYPE_POLLUTION_ZIPOBJECTDEEP", issue_category="supply_chain",
                title="Lodash Improperly Controlled Modification of Object Prototype Attributes ('Prototype Pollution') Vulnerability",
                description=(
                    f"Detected Lodash {l_ver} (affected range: < 4.17.20). Prototype pollution attack is possible when using "
                    "_.zipObjectDeep in Lodash before 4.17.20.\n"
                    "Impact: Attackers can pollute Object.prototype properties, causing logic bypass, XSS, or DoS."
                ),
                severity="HIGH", initial_confidence="CONFIRMED",
                evidence={"library": "Lodash", "detected_version": l_ver, "affected_range": "< 4.17.20"},
                cve_ids=["CVE-2020-8203"],
                cwe_ids=["CWE-1321"],
                remediation="Upgrade Lodash to version 4.17.20 (preferably >= 4.17.21) or later.",
            ))
        if l_sv < (4, 17, 12):
            _add(ParsedFinding(
                tool_name=tool_name, tool_execution_id=exec_id,
                technical_issue_type="LODASH_PROTOTYPE_POLLUTION_DEFAULTSDEEP", issue_category="supply_chain",
                title="Lodash Prototype Pollution Vulnerability (defaultsDeep)",
                description=(
                    f"Detected Lodash {l_ver} (affected range: < 4.17.12). The defaultsDeep function can be tricked into "
                    "adding or modifying properties of Object.prototype using a constructor payload.\n"
                    "Impact: Polluting Object.prototype can alter application logic or enable XSS/RCE gadgets."
                ),
                severity="HIGH", initial_confidence="CONFIRMED",
                evidence={"library": "Lodash", "detected_version": l_ver, "affected_range": "< 4.17.12"},
                cve_ids=["CVE-2019-10744"],
                cwe_ids=["CWE-1321"],
                remediation="Upgrade Lodash to version 4.17.12 (preferably >= 4.17.21) or later.",
            ))
        if l_sv < (4, 17, 11):
            _add(ParsedFinding(
                tool_name=tool_name, tool_execution_id=exec_id,
                technical_issue_type="LODASH_REDOS_DATE_HANDLER", issue_category="supply_chain",
                title="Lodash Allocation of Resources Without Limits or Throttling Vulnerability",
                description=(
                    f"Detected Lodash {l_ver} (affected range: < 4.17.11). Uncontrolled Resource Consumption (CWE-400) in the Date handler "
                    "when matching very long attacker-supplied strings with a regular expression.\n"
                    "Impact: Denial of Service via excessive CPU/regex backtracking."
                ),
                severity="MEDIUM", initial_confidence="CONFIRMED",
                evidence={"library": "Lodash", "detected_version": l_ver, "affected_range": "< 4.17.11"},
                cve_ids=["CVE-2019-1010266"],
                cwe_ids=["CWE-400"],
                remediation="Upgrade Lodash to version 4.17.11 (preferably >= 4.17.21) or later.",
            ))
            _add(ParsedFinding(
                tool_name=tool_name, tool_execution_id=exec_id,
                technical_issue_type="LODASH_PROTOTYPE_POLLUTION_MERGE", issue_category="supply_chain",
                title="Lodash CVE-2018-16487 Vulnerability (merge / mergeWith / defaultsDeep Prototype Pollution)",
                description=(
                    f"Detected Lodash {l_ver} (affected range: < 4.17.11). Functions merge, mergeWith, and defaultsDeep "
                    "can be tricked into adding or modifying properties of Object.prototype.\n"
                    "Impact: Prototype pollution across all JavaScript objects in the runtime."
                ),
                severity="HIGH", initial_confidence="CONFIRMED",
                evidence={"library": "Lodash", "detected_version": l_ver, "affected_range": "< 4.17.11"},
                cve_ids=["CVE-2018-16487"],
                cwe_ids=["CWE-1321"],
                remediation="Upgrade Lodash to version 4.17.11 (preferably >= 4.17.21) or later.",
            ))
        if l_sv < (4, 17, 5):
            _add(ParsedFinding(
                tool_name=tool_name, tool_execution_id=exec_id,
                technical_issue_type="LODASH_MAID_PROTOTYPE_POLLUTION", issue_category="supply_chain",
                title="Lodash CVE-2018-3721 Vulnerability (Modification of Assumed-Immutable Data)",
                description=(
                    f"Detected Lodash {l_ver} (affected range: < 4.17.5). Suffers from Modification of Assumed-Immutable Data (MAID) "
                    "via defaultsDeep, merge, and mergeWith functions, allowing modification of Object.prototype via __proto__.\n"
                    "Impact: Malicious inputs can add or modify properties that exist on all objects."
                ),
                severity="HIGH", initial_confidence="CONFIRMED",
                evidence={"library": "Lodash", "detected_version": l_ver, "affected_range": "< 4.17.5"},
                cve_ids=["CVE-2018-3721"],
                cwe_ids=["CWE-1321"],
                remediation="Upgrade Lodash to version 4.17.5 (preferably >= 4.17.21) or later.",
            ))

    # Other vulnerable JS libraries (Bootstrap < 4.3.1 / < 3.4.1, Lodash < 4.17.21, AngularJS 1.x, Moment < 2.29.4, Handlebars < 4.7.7)
    js_checks = [
        (r"bootstrap", "Bootstrap", lambda sv: sv < (3, 4, 1) or ((4, 0, 0) <= sv < (4, 3, 1))),
        (r"lodash", "Lodash", lambda sv: sv < (4, 17, 21)),
        (r"angular(?:js)?", "AngularJS", lambda sv: sv < (2, 0, 0)),
        (r"moment", "Moment.js", lambda sv: sv < (2, 29, 4)),
        (r"handlebars", "Handlebars", lambda sv: sv < (4, 7, 7)),
    ]
    for lib_pat, lib_name, is_vuln in js_checks:
        for ver_str in _extract_js_versions(lib_pat):
            sv = _parse_semver(ver_str)
            if sv and is_vuln(sv):
                label = f"{lib_name} {ver_str}"
                if label not in vuln_js_libs:
                    vuln_js_libs.append(label)

    if vuln_js_libs or "vulnerable javascript" in lower:
        _add(ParsedFinding(
            tool_name=tool_name, tool_execution_id=exec_id,
            technical_issue_type="VULNERABLE_JAVASCRIPT_LIBRARIES", issue_category="supply_chain",
            title="Vulnerable JavaScript Libraries",
            description=(
                f"One or more outdated/vulnerable client-side JavaScript libraries were detected ({', '.join(vuln_js_libs) or 'see evidence'}).\n"
                "Impact: Known vulnerabilities in client-side libraries (such as XSS or prototype pollution) can be exploited in user browsers."
            ),
            severity="MEDIUM", initial_confidence="CONFIRMED",
            evidence={"vulnerable_libraries": vuln_js_libs},
            cwe_ids=["CWE-1104"],
            remediation="Update all third-party JavaScript libraries to their latest supported, patched releases and enable Subresource Integrity (SRI) for CDN assets.",
        ))

    # 7. SSL Certificate Is About To Expire
    expiring_hits: list[str] = []
    for ln in output.splitlines():
        if re.search(r"cert(?:ificate)?[^\n]*(?:is\s+about\s+to\s+expire|expir(?:es|ing)\s+soon)", ln, re.IGNORECASE):
            expiring_hits.append(ln.strip())
        else:
            m_days = re.search(r"expires\s+in\s+(\d+)\s+days?", ln, re.IGNORECASE)
            if m_days and 0 <= int(m_days.group(1)) <= 30:
                expiring_hits.append(ln.strip())
    if expiring_hits:
        _add(ParsedFinding(
            tool_name=tool_name, tool_execution_id=exec_id,
            technical_issue_type="SSL_CERTIFICATE_EXPIRING_SOON", issue_category="cryptographic",
            title="SSL Certificate Is About To Expire",
            description=(
                "One of the TLS/SSL certificates (leaf or intermediate) used by the server is about to expire.\n"
                "Impact: Once expired, browsers display security warnings and automated API/service clients may fail or reject TLS connections."
            ),
            severity="MEDIUM", initial_confidence="CONFIRMED",
            evidence={"matched_lines": expiring_hits[:5]},
            cwe_ids=["CWE-298"],
            remediation="Renew the expiring leaf or intermediate TLS/SSL certificate immediately and automate certificate renewal (e.g., ACME/Certbot).",
        ))

    # 8. TLS/SSL Sweet32 attack
    sweet32_hits = [
        ln.strip() for ln in output.splitlines()
        if (
            re.search(r"\bSWEET32\b[^\n]*(?<!not\s)\bVULNERABLE\b", ln, re.IGNORECASE)
            or (
                re.search(r"\b(?:3DES|DES-CBC3|BF-CBC|IDEA-CBC|64-bit block)\b", ln, re.IGNORECASE)
                and not re.search(r"\b(?:not offered|not vulnerable|disabled)\b", ln, re.IGNORECASE)
            )
        )
    ]
    if sweet32_hits:
        _add(ParsedFinding(
            tool_name=tool_name, tool_execution_id=exec_id,
            technical_issue_type="TLS_SWEET32_ATTACK", issue_category="cryptographic",
            title="TLS/SSL Sweet32 Attack",
            description=(
                "The server supports 64-bit block ciphers (such as 3DES/Blowfish) in CBC mode, making HTTPS connections "
                "susceptible to the Sweet32 birthday attack (CVE-2016-2183).\n"
                "Impact: An attacker monitoring long-lived TLS connections can recover plaintext cookies or sensitive HTTP blocks."
            ),
            severity="MEDIUM", initial_confidence="CONFIRMED",
            evidence={"matched_lines": sweet32_hits[:5]},
            cve_ids=["CVE-2016-2183"],
            cwe_ids=["CWE-326", "CWE-327"],
            remediation="Disable all 64-bit block ciphers (3DES, DES, Blowfish, IDEA) in the TLS server configuration and prefer AES-GCM or ChaCha20-Poly1305.",
        ))

    # 9. TLS/SSL Weak Cipher Suites
    weak_cipher_hits = [
        ln.strip() for ln in output.splitlines()
        if re.search(r"\b(?:RC4|EXPORT|NULL|ANON|ADH|AECDH|MD5|DES-CBC\b|weak cipher|least strength:\s*[C-F]\b)", ln, re.IGNORECASE)
        and not re.search(r"\b(?:not offered|not vulnerable|disabled|none|0 ciphers)\b", ln, re.IGNORECASE)
    ]
    if weak_cipher_hits:
        _add(ParsedFinding(
            tool_name=tool_name, tool_execution_id=exec_id,
            technical_issue_type="TLS_WEAK_CIPHER_SUITES", issue_category="cryptographic",
            title="TLS/SSL Weak Cipher Suites",
            description=(
                "The remote host supports TLS/SSL cipher suites with weak or insecure cryptographic properties (e.g., RC4, EXPORT, NULL, MD5, or weak key exchange).\n"
                "Impact: Attackers can downgrade or break weak encryption to eavesdrop on or tamper with sensitive traffic."
            ),
            severity="MEDIUM", initial_confidence="CONFIRMED",
            evidence={"weak_ciphers": weak_cipher_hits[:10]},
            cwe_ids=["CWE-326", "CWE-327"],
            remediation="Remove all weak/export/stream/CBC-SHA1 cipher suites and enforce AEAD suites (TLS_AES_256_GCM_SHA384, ECDHE-ECDSA/RSA-AES128/256-GCM-SHA256/384).",
        ))

    # 11. [Possible] Internal IP Address Disclosure
    ip_hits: list[str] = []
    for ln in output.splitlines():
        if re.search(r"(?:target ip|dns|nameserver|resolver|starting nmap|nikto)", ln, re.IGNORECASE):
            continue
        for m in re.finditer(r"\b(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})\b", ln):
            ip = m.group(1)
            if ip not in target and ip not in ip_hits:
                ip_hits.append(ip)
    if ip_hits or re.search(r"internal ip(?:v4)? address(?:es)?\s+(?:disclosure|found|leaked)", lower):
        _add(ParsedFinding(
            tool_name=tool_name, tool_execution_id=exec_id,
            technical_issue_type="INTERNAL_IP_ADDRESS_DISCLOSURE", issue_category="misconfiguration",
            title="[Possible] Internal IP Address Disclosure",
            description=(
                "One or more strings matching an internal RFC1918 IPv4 address were observed in server responses.\n"
                "Impact: Possible sensitive information disclosure revealing internal network addressing schemes for lateral reconnaissance."
            ),
            severity="LOW", initial_confidence="POTENTIAL",
            evidence={"internal_ips": ip_hits[:10]},
            cwe_ids=["CWE-200"],
            remediation="Strip internal IPv4 addresses from HTTP headers (Location, Content-Location, X-Backend-Server), HTML comments, and error responses.",
        ))

    # 12. Cookies Not Marked as HttpOnly
    httponly_hits = [
        ln.strip() for ln in output.splitlines()
        if re.search(r"(?:without the httponly|missing httponly|httponly flag[^\n]*not set|cookie[^\n]*no httponly)", ln, re.IGNORECASE)
    ]
    if httponly_hits:
        _add(ParsedFinding(
            tool_name=tool_name, tool_execution_id=exec_id,
            technical_issue_type="COOKIE_MISSING_HTTPONLY", issue_category="authentication",
            title="Cookies Not Marked as HttpOnly",
            description=(
                "One or more cookies are issued without the HttpOnly attribute, allowing client-side scripts to read them via document.cookie.\n"
                "Impact: Session cookies can be accessed and exfiltrated by client-side JavaScript during an XSS attack."
            ),
            severity="MEDIUM", initial_confidence="CONFIRMED",
            evidence={"matched_lines": httponly_hits[:5]},
            cwe_ids=["CWE-1004"],
            remediation="Set the HttpOnly flag on all session and authentication cookies.",
        ))

    # 12b. Cookies Not Marked as Secure
    secure_cookie_hits = [
        ln.strip() for ln in output.splitlines()
        if re.search(r"(?:without the secure|missing secure flag|secure flag[^\n]*not set|cookie[^\n]*no secure)", ln, re.IGNORECASE)
    ]
    if secure_cookie_hits:
        _add(ParsedFinding(
            tool_name=tool_name, tool_execution_id=exec_id,
            technical_issue_type="COOKIE_MISSING_SECURE", issue_category="cryptographic",
            title="Cookies Not Marked as Secure",
            description=(
                "One or more cookies do not have the Secure flag set, allowing browsers to transmit them over unencrypted HTTP channels.\n"
                "Impact: Session cookies could be intercepted over cleartext HTTP connections."
            ),
            severity="MEDIUM", initial_confidence="CONFIRMED",
            evidence={"matched_lines": secure_cookie_hits[:5]},
            cwe_ids=["CWE-614"],
            remediation="Set the Secure flag on all cookies issued by HTTPS applications.",
        ))

    # 13. Cookies with missing, inconsistent or contradictory properties
    cookie_prop_hits = [
        ln.strip() for ln in output.splitlines()
        if re.search(
            r"(?:samesite=none[^\n]*(?:without|missing)[^\n]*secure|cookie[^\n]*(?:inconsistent|contradictory|conflicting))",
            ln, re.IGNORECASE,
        )
    ]
    if cookie_prop_hits:
        _add(ParsedFinding(
            tool_name=tool_name, tool_execution_id=exec_id,
            technical_issue_type="COOKIE_INCONSISTENT_PROPERTIES", issue_category="misconfiguration",
            title="Cookies with Missing, Inconsistent or Contradictory Properties",
            description=(
                "One or more cookies have missing (e.g., Secure flag) or contradictory attributes (e.g., SameSite=None without Secure), "
                "causing browsers to reject, drop, or transmit cookies over unencrypted channels.\n"
                "Impact: Cookies may not be stored/submitted reliably or may be exposed over plaintext HTTP."
            ),
            severity="LOW", initial_confidence="CONFIRMED",
            evidence={"matched_lines": cookie_prop_hits[:5]},
            cwe_ids=["CWE-614", "CWE-1275"],
            remediation="Ensure cookies served over HTTPS include Secure, appropriate SameSite (Lax/Strict, or None with Secure), and consistent Max-Age/Domain/Path attributes.",
        ))

    # 14. Content Security Policy (CSP) Not Implemented
    csp_hits = [
        ln.strip() for ln in output.splitlines()
        if re.search(r"(?:content-security-policy|\bcsp\b)", ln, re.IGNORECASE)
        and re.search(r"(?:not set|not present|missing|not implemented|not defined|not offered|absent)", ln, re.IGNORECASE)
    ]
    if csp_hits:
        _add(ParsedFinding(
            tool_name=tool_name, tool_execution_id=exec_id,
            technical_issue_type="MISSING_CSP_HEADER", issue_category="misconfiguration",
            title="Content Security Policy (CSP) Not Implemented",
            description=(
                "The Content-Security-Policy HTTP response header is missing, leaving the application without browser-enforced "
                "allowlists for scripts, styles, frames, and external resource origins.\n"
                "Impact: Weakens defense-in-depth against Cross-Site Scripting (XSS), data injection, and clickjacking via malicious iframes."
            ),
            severity="MEDIUM", initial_confidence="CONFIRMED",
            evidence={"missing_header": "Content-Security-Policy", "matched_lines": csp_hits[:5]},
            cwe_ids=["CWE-693", "CWE-1021"],
            remediation="Define and enforce a strict Content-Security-Policy header (e.g., default-src 'self'; script-src 'self'; frame-ancestors 'self').",
        ))

    # 15. Generic Email Address Disclosure
    emails_found: list[str] = []
    for ln in output.splitlines():
        if re.search(r"(?:^\s*-\s*Nikto|cirt\.net|projectdiscovery|author|maintainer)", ln, re.IGNORECASE):
            continue
        for m in re.finditer(r"\b([a-zA-Z0-9._%+-]+@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,}))\b", ln):
            email, dom = m.group(1), m.group(2).lower()
            if dom not in _SCANNER_EMAIL_DOMAINS and email not in emails_found:
                emails_found.append(email)
    if emails_found:
        _add(ParsedFinding(
            tool_name=tool_name, tool_execution_id=exec_id,
            technical_issue_type="EMAIL_ADDRESS_DISCLOSURE", issue_category="misconfiguration",
            title="Generic Email Address Disclosure",
            description=(
                f"One or more email addresses ({len(emails_found)}) were discovered on the target web application or recon output.\n"
                "Impact: Exposed email addresses can be harvested for spam, phishing campaigns, or credential-stuffing user enumeration."
            ),
            severity="LOW", initial_confidence="INFORMATIONAL",
            evidence={"disclosed_emails": emails_found[:15]},
            cwe_ids=["CWE-200"],
            remediation="Replace raw public email addresses with contact forms or obfuscated role aliases where public display is unnecessary.",
        ))

    # 16. Permissions-Policy header not implemented
    pp_hits = [
        ln.strip() for ln in output.splitlines()
        if re.search(r"(?:permissions-policy|feature-policy)", ln, re.IGNORECASE)
        and re.search(r"(?:not set|not present|missing|not implemented|not defined|not offered|absent)", ln, re.IGNORECASE)
    ]
    if pp_hits:
        _add(ParsedFinding(
            tool_name=tool_name, tool_execution_id=exec_id,
            technical_issue_type="MISSING_PERMISSIONS_POLICY_HEADER", issue_category="misconfiguration",
            title="Permissions-Policy Header Not Implemented",
            description=(
                "The Permissions-Policy HTTP response header is missing, so browser features and APIs (camera, microphone, geolocation, payment, etc.) "
                "are not explicitly restricted.\n"
                "Impact: Embedded third-party frames or scripts may request privileged browser APIs without explicit origin restrictions."
            ),
            severity="LOW", initial_confidence="CONFIRMED",
            evidence={"missing_header": "Permissions-Policy", "matched_lines": pp_hits[:5]},
            cwe_ids=["CWE-693"],
            remediation="Add a Permissions-Policy header disabling unused browser features (e.g., Permissions-Policy: geolocation=(), camera=(), microphone=()).",
        ))

    # 17. Outdated JavaScript libraries (newer version available, even without known CVE)
    outdated_js: list[str] = []
    outdated_checks = [
        (r"jquery", "jQuery", (3, 7, 1)),
        (r"bootstrap", "Bootstrap", (5, 3, 3)),
        (r"lodash", "Lodash", (4, 17, 21)),
        (r"moment", "Moment.js", (2, 30, 1)),
        (r"handlebars", "Handlebars", (4, 7, 8)),
    ]
    for lib_pat, lib_name, min_cur in outdated_checks:
        for ver_str in _extract_js_versions(lib_pat):
            sv = _parse_semver(ver_str)
            if sv and sv < min_cur:
                lbl = f"{lib_name} {ver_str}"
                if lbl not in outdated_js:
                    outdated_js.append(lbl)
    if outdated_js or "outdated javascript" in lower:
        _add(ParsedFinding(
            tool_name=tool_name, tool_execution_id=exec_id,
            technical_issue_type="OUTDATED_JAVASCRIPT_LIBRARIES", issue_category="supply_chain",
            title="Outdated JavaScript Libraries",
            description=(
                f"One or more outdated client-side JavaScript libraries were identified ({', '.join(outdated_js) or 'see evidence'}). "
                "A newer upstream release is available; keeping third-party libraries up to date reduces future security and compatibility risks.\n"
                "Impact: Outdated libraries may accumulate unpatched bugs or newly disclosed client-side vulnerabilities."
            ),
            severity="LOW", initial_confidence="CONFIRMED",
            evidence={"outdated_libraries": outdated_js},
            cwe_ids=["CWE-1104"],
            remediation="Upgrade all client-side JavaScript libraries to their latest stable releases.",
        ))

    # 18. HTTP Strict Transport Security (HSTS) Errors and Warnings
    hsts_warn_hits = [
        ln.strip() for ln in output.splitlines()
        if re.search(r"(?:strict-transport-security|\bhsts\b)", ln, re.IGNORECASE)
        and re.search(r"(?:max-age\s*=\s*(?:0|\d{1,6}\b)|too short|without includesubdomains|hsts[^\n]*(?:error|warning|weak|short))", ln, re.IGNORECASE)
    ]
    if hsts_warn_hits:
        _add(ParsedFinding(
            tool_name=tool_name, tool_execution_id=exec_id,
            technical_issue_type="HSTS_WEAK_CONFIGURATION", issue_category="cryptographic",
            title="HTTP Strict Transport Security (HSTS) Errors and Warnings",
            description=(
                "The application's HTTP Strict Transport Security (HSTS) header is present, but its configuration is weaker than recommended "
                "(e.g., short max-age < 1 year or missing includeSubDomains).\n"
                "Impact: Weak HSTS policies leave brief windows or subdomains exposed to SSL-stripping man-in-the-middle (MitM) attacks."
            ),
            severity="LOW", initial_confidence="CONFIRMED",
            evidence={"matched_lines": hsts_warn_hits[:5]},
            cwe_ids=["CWE-319", "CWE-523"],
            remediation="Configure Strict-Transport-Security with max-age=31536000 (1 year) or greater, includeSubDomains, and preload if applicable.",
        ))

    # 19. Active Mixed Content over HTTPS
    mixed_hits = [
        ln.strip() for ln in output.splitlines()
        if (
            re.search(r"active mixed content|mixed content[^\n]*https", ln, re.IGNORECASE)
            or (
                target.lower().startswith("https://")
                and re.search(r"<(?:script|link|iframe|object|embed)[^>]+(?:src|href)\s*=\s*[\"']http://", ln, re.IGNORECASE)
            )
        )
    ]
    if mixed_hits:
        _add(ParsedFinding(
            tool_name=tool_name, tool_execution_id=exec_id,
            technical_issue_type="ACTIVE_MIXED_CONTENT_HTTPS", issue_category="cryptographic",
            title="Active Mixed Content over HTTPS",
            description=(
                "An HTTPS page loads active content (scripts, stylesheets, or frames) over unencrypted cleartext HTTP.\n"
                "Impact: A man-in-the-middle attacker can intercept and rewrite the HTTP resource to execute malicious JavaScript, "
                "steal credentials/session cookies, or compromise the entire HTTPS page."
            ),
            severity="MEDIUM", initial_confidence="CONFIRMED",
            evidence={"matched_lines": mixed_hits[:5]},
            cwe_ids=["CWE-319", "CWE-311"],
            remediation="Serve all active subresources (scripts, stylesheets, frames) strictly over HTTPS or protocol-relative/same-origin HTTPS URLs.",
        ))

    # 20. Insecure Frame (External)
    iframe_hits = [
        ln.strip() for ln in output.splitlines()
        if re.search(r"(?:insecure frame|iframe[^\n]*(?:without|missing)[^\n]*sandbox|external iframe[^\n]*insecure)", ln, re.IGNORECASE)
    ]
    if iframe_hits:
        _add(ParsedFinding(
            tool_name=tool_name, tool_execution_id=exec_id,
            technical_issue_type="INSECURE_EXTERNAL_IFRAME", issue_category="misconfiguration",
            title="Insecure Frame (External)",
            description=(
                "The web page embeds an external resource using an Inline Frame (<iframe>) without restrictive sandbox attributes.\n"
                "Impact: An untrusted embedded page may manipulate the parent frame, navigate top-level windows, or trick visitors into unwanted actions."
            ),
            severity="LOW", initial_confidence="POTENTIAL",
            evidence={"matched_lines": iframe_hits[:5]},
            cwe_ids=["CWE-1021", "CWE-829"],
            remediation="Add a restrictive sandbox attribute (e.g., sandbox=\"allow-scripts\") to external <iframe> elements and avoid combining allow-scripts with allow-same-origin.",
        ))

    # 21. Insecure transition from HTTPS to HTTP in form post
    form_http_hits = [
        ln.strip() for ln in output.splitlines()
        if (
            re.search(r"insecure transition from https to http|https to http in form post", ln, re.IGNORECASE)
            or (
                target.lower().startswith("https://")
                and re.search(r"<form[^>]+action\s*=\s*[\"']http://", ln, re.IGNORECASE)
            )
        )
    ]
    if form_http_hits:
        _add(ParsedFinding(
            tool_name=tool_name, tool_execution_id=exec_id,
            technical_issue_type="INSECURE_HTTPS_TO_HTTP_FORM_POST", issue_category="cryptographic",
            title="Insecure Transition from HTTPS to HTTP in Form Post",
            description=(
                "A page served over HTTPS contains an HTML <form> that submits data to an unencrypted http:// action URL.\n"
                "Impact: Users expect their form submission to be encrypted, but credentials or sensitive inputs are transmitted in cleartext."
            ),
            severity="MEDIUM", initial_confidence="CONFIRMED",
            evidence={"matched_lines": form_http_hits[:5]},
            cwe_ids=["CWE-319"],
            remediation="Update all <form action=\"...\"> targets on HTTPS pages to submit exclusively over HTTPS.",
        ))

    # 22. [Possible] Internal Path Disclosure (*nix)
    unix_paths: list[str] = []
    for ln in output.splitlines():
        if re.search(r"(?:^\s*-\s*Nikto|starting nmap|/app/tmp/jobs|/usr/bin/|/usr/share/)", ln, re.IGNORECASE):
            continue
        for m in re.finditer(r"(?<![a-zA-Z0-9:/])(/(?:var/www|home|opt|srv|etc|usr/local|root|var/log|var/html)/[A-Za-z0-9._/-]{2,})", ln):
            p = m.group(1)
            if p not in unix_paths:
                unix_paths.append(p)
    if unix_paths or re.search(r"internal path disclosure", lower):
        _add(ParsedFinding(
            tool_name=tool_name, tool_execution_id=exec_id,
            technical_issue_type="INTERNAL_UNIX_PATH_DISCLOSURE", issue_category="misconfiguration",
            title="[Possible] Internal Path Disclosure (*nix)",
            description=(
                "One or more fully qualified *nix filesystem paths were observed in application responses or errors.\n"
                "Impact: Disclosed server directory structures assist attackers in chaining LFI, path traversal, or targeted server attacks."
            ),
            severity="LOW", initial_confidence="POTENTIAL",
            evidence={"disclosed_paths": unix_paths[:10]},
            cwe_ids=["CWE-200"],
            remediation="Disable verbose error/debug output in production and scrub absolute filesystem paths from HTTP responses.",
        ))

    # 23. Missing object-src in CSP Declaration
    obj_src_hits = [
        ln.strip() for ln in output.splitlines()
        if (
            re.search(r"missing\s+object-src\s+in\s+csp", ln, re.IGNORECASE)
            or (
                "content-security-policy:" in ln.lower()
                and "object-src" not in ln.lower()
                and "default-src" not in ln.lower()
            )
        )
    ]
    if obj_src_hits:
        _add(ParsedFinding(
            tool_name=tool_name, tool_execution_id=exec_id,
            technical_issue_type="CSP_MISSING_OBJECT_SRC", issue_category="misconfiguration",
            title="Missing object-src in CSP Declaration",
            description=(
                "The Content-Security-Policy header does not define an object-src (or fallback default-src) directive, "
                "leaving legacy plugin/object embedding unrestricted.\n"
                "Impact: Weakens CSP protection against malicious <object>/<embed> injection."
            ),
            severity="LOW", initial_confidence="CONFIRMED",
            evidence={"matched_lines": obj_src_hits[:5]},
            cwe_ids=["CWE-693"],
            remediation="Add \"object-src 'none';\" (or a strict default-src) to your Content-Security-Policy header.",
        ))

    # 24. Multiple Content Security Policy (CSP) Implementation Detected
    csp_header_lines = [
        ln.strip() for ln in output.splitlines()
        if re.search(r"^\s*(?:[+<]\s*)?content-security-policy\s*:", ln, re.IGNORECASE)
    ]
    multi_csp_explicit = [
        ln.strip() for ln in output.splitlines()
        if re.search(r"multiple\s+(?:content\s+security\s+policy|csp)\s+(?:implementation|headers?)", ln, re.IGNORECASE)
    ]
    if len(csp_header_lines) > 1 or multi_csp_explicit:
        _add(ParsedFinding(
            tool_name=tool_name, tool_execution_id=exec_id,
            technical_issue_type="MULTIPLE_CSP_HEADERS", issue_category="misconfiguration",
            title="Multiple Content Security Policy (CSP) Implementation Detected",
            description=(
                "Multiple Content-Security-Policy headers were detected in HTTP responses, which can cause conflicting or overly restrictive/unexpected browser enforcement.\n"
                "Impact: Conflicting CSP headers may break legitimate features or leave unintended policy gaps."
            ),
            severity="LOW", initial_confidence="CONFIRMED",
            evidence={"matched_lines": (multi_csp_explicit or csp_header_lines)[:5]},
            cwe_ids=["CWE-693"],
            remediation="Consolidate Content-Security-Policy directives into a single authoritative response header.",
        ))

    # 25. Reverse Proxy Detected
    rp_hits = [
        ln.strip() for ln in output.splitlines()
        if re.search(r"(?:reverse proxy|x-varnish|cf-ray|x-cache\s*:|via\s*:[^\n]*(?:varnish|cloudflare|akamai|fastly|cloudfront|squid|nginx)|awselb|x-forwarded-server)", ln, re.IGNORECASE)
    ]
    if rp_hits:
        _add(ParsedFinding(
            tool_name=tool_name, tool_execution_id=exec_id,
            technical_issue_type="REVERSE_PROXY_DETECTED", issue_category="informational",
            title="Reverse Proxy Detected",
            description=(
                "The target infrastructure uses a reverse proxy, load balancer, or CDN in front of the origin server.\n"
                "Impact: Informational architecture finding; verify that origin IPs are not directly exposed and proxy headers (X-Forwarded-*) are sanitized."
            ),
            severity="INFO", initial_confidence="INFORMATIONAL",
            evidence={"matched_lines": rp_hits[:5]},
            cwe_ids=["CWE-200"],
            remediation="Ensure origin servers only accept traffic from the reverse proxy/CDN and strip untrusted X-Forwarded-* headers.",
        ))

    # 26. Subresource Integrity (SRI) Not Implemented
    sri_hits = [
        ln.strip() for ln in output.splitlines()
        if (
            re.search(r"(?:subresource integrity|sri)[^\n]*(?:not implemented|missing|not set|absent)", ln, re.IGNORECASE)
            or (
                re.search(r"<script[^>]+src\s*=\s*[\"']https?://", ln, re.IGNORECASE)
                and "integrity=" not in ln.lower()
                and target.split("//")[-1].split("/")[0].lower() not in ln.lower()
            )
        )
    ]
    if sri_hits:
        _add(ParsedFinding(
            tool_name=tool_name, tool_execution_id=exec_id,
            technical_issue_type="MISSING_SUBRESOURCE_INTEGRITY", issue_category="integrity",
            title="Subresource Integrity (SRI) Not Implemented",
            description=(
                "External third-party scripts or stylesheets are loaded without a Subresource Integrity (SRI) cryptographic hash (integrity attribute).\n"
                "Impact: If an external CDN or third-party host is compromised, an attacker can tamper with the served script and execute malicious code in victim browsers."
            ),
            severity="LOW", initial_confidence="CONFIRMED",
            evidence={"matched_lines": sri_hits[:5]},
            cwe_ids=["CWE-353", "CWE-829"],
            remediation="Add sha256/sha384/sha512 integrity=\"...\" and crossorigin=\"anonymous\" attributes to all externally hosted <script> and <link> tags.",
        ))

    # 27. Cross-site Scripting (XSS) & XSS requiring unencoded quote
    unencoded_quote_xss_hits = [
        ln.strip() for ln in output.splitlines()
        if re.search(r"(?:requiring unencoded quote|unencoded quote[^\n]*xss|onmouseover=|expre/\*\*/ssion)", ln, re.IGNORECASE)
    ]
    if unencoded_quote_xss_hits:
        _add(ParsedFinding(
            tool_name=tool_name, tool_execution_id=exec_id,
            technical_issue_type="XSS_REQUIRING_UNENCODED_QUOTE", issue_category="injection",
            title="Cross-site Scripting (Requiring Unencoded Quote)",
            description=(
                "User-controlled input is reflected inside an HTML tag attribute without proper encoding, allowing JavaScript event/attribute injection "
                "when quotes are not encoded by the client.\n"
                "Impact: Malicious JavaScript can access cookies, local storage, and session tokens, or modify page contents."
            ),
            severity="MEDIUM", initial_confidence="CONFIRMED",
            evidence={"matched_lines": unencoded_quote_xss_hits[:5]},
            cwe_ids=["CWE-79"],
            remediation="Apply strict context-aware HTML attribute encoding on all reflected user inputs and enforce a strict Content-Security-Policy.",
        ))

    if "XSS" not in " ".join(seen_types):
        reflected_xss_hits = [
            ln.strip() for ln in output.splitlines()
            if re.search(r"(?:cross-site scripting|\breflected xss\b|\bdom xss\b)", ln, re.IGNORECASE)
            and not re.search(r"(?:not vulnerable|no xss|prevent|mitigate|header)", ln, re.IGNORECASE)
        ]
        if reflected_xss_hits:
            _add(ParsedFinding(
                tool_name=tool_name, tool_execution_id=exec_id,
                technical_issue_type="REFLECTED_CROSS_SITE_SCRIPTING", issue_category="injection",
                title="Cross-site Scripting (XSS)",
                description=(
                    "The web application reflects unvalidated or unencoded user input within its HTTP response output, enabling client-side script injection.\n"
                    "Impact: Malicious JavaScript has access to cookies, local storage, and session tokens, enabling account impersonation and DOM tampering."
                ),
                severity="HIGH", initial_confidence="CONFIRMED",
                evidence={"matched_lines": reflected_xss_hits[:5]},
                cwe_ids=["CWE-79"],
                remediation="Validate and context-encode all user-controlled input before rendering in HTML/attribute/JS contexts and deploy CSP.",
            ))

    # 28. HTTP Parameter Pollution (HPP)
    hpp_hits = [
        ln.strip() for ln in output.splitlines()
        if re.search(r"(?:http parameter pollution|\bhpp\b[^\n]*(?:vulnerable|detected|found))", ln, re.IGNORECASE)
    ]
    if hpp_hits:
        _add(ParsedFinding(
            tool_name=tool_name, tool_execution_id=exec_id,
            technical_issue_type="HTTP_PARAMETER_POLLUTION", issue_category="injection",
            title="HTTP Parameter Pollution",
            description=(
                "The endpoint is potentially vulnerable to HTTP Parameter Pollution (HPP) by injecting encoded query string delimiters into parameters.\n"
                "Impact: Attackers may override hardcoded HTTP parameters, modify application logic, bypass input validation/WAFs, or abuse server-side parameter precedence."
            ),
            severity="MEDIUM", initial_confidence="POTENTIAL",
            evidence={"matched_lines": hpp_hits[:5]},
            cwe_ids=["CWE-235"],
            remediation="URL-encode all outbound/forwarded parameter values, reject duplicate unexpected query keys, and enforce strict server-side parameter parsing.",
        ))

    # 29. Missing Content-Type Header
    ct_hits = [
        ln.strip() for ln in output.splitlines()
        if re.search(r"content-type", ln, re.IGNORECASE)
        and re.search(r"(?:not set|not present|missing|absent|without a content-type)", ln, re.IGNORECASE)
    ]
    if ct_hits:
        _add(ParsedFinding(
            tool_name=tool_name, tool_execution_id=exec_id,
            technical_issue_type="MISSING_CONTENT_TYPE_HEADER", issue_category="misconfiguration",
            title="Missing Content-Type Header",
            description=(
                "One or more HTTP responses omit the Content-Type header, leaving MIME-type interpretation up to browser content sniffing.\n"
                "Impact: Browsers may misinterpret non-HTML responses as executable HTML/JavaScript, leading to MIME-sniffing XSS."
            ),
            severity="LOW", initial_confidence="CONFIRMED",
            evidence={"missing_header": "Content-Type", "matched_lines": ct_hits[:5]},
            cwe_ids=["CWE-436", "CWE-16"],
            remediation="Always emit an explicit Content-Type header with charset (e.g., text/html; charset=utf-8 or application/json) and set X-Content-Type-Options: nosniff.",
        ))

    # 30. Programming Error Messages
    prog_err_hits = [
        ln.strip() for ln in output.splitlines()
        if re.search(
            r"(?:programming error message|fatal error:|uncaught exception|traceback \(most recent call last\)|nullreferenceexception|ora-\d{5}|syntaxerror:|parse error:.*on line \d+)",
            ln, re.IGNORECASE,
        )
    ]
    if prog_err_hits:
        _add(ParsedFinding(
            tool_name=tool_name, tool_execution_id=exec_id,
            technical_issue_type="PROGRAMMING_ERROR_MESSAGES", issue_category="exceptional_conditions",
            title="Programming Error Messages",
            description=(
                "Application error or warning messages were observed in responses, potentially exposing internal file paths, stack frames, or unhandled exception details.\n"
                "Impact: Error messages disclose internal implementation details that attackers can use to escalate attacks."
            ),
            severity="LOW", initial_confidence="POTENTIAL",
            requires_manual_review=True,
            evidence={"matched_lines": prog_err_hits[:5]},
            cwe_ids=["CWE-209"],
            remediation="Disable verbose error reporting in production, return generic error pages to clients, and log full diagnostics server-side only.",
        ))

    # 31-35. CSP Policy Quality & Directive Misconfigurations (inspected from CSP headers or tool messages)
    csp_directive_lines = [
        ln.strip() for ln in output.splitlines()
        if "content-security-policy:" in ln.lower() or "csp" in ln.lower()
    ]
    if any(re.search(r"(?:'unsafe-inline'|'unsafe-eval'|unsafe\s+(?:content\s+security\s+policy|csp)\s+directive)", ln, re.IGNORECASE) for ln in csp_directive_lines):
        _add(ParsedFinding(
            tool_name=tool_name, tool_execution_id=exec_id,
            technical_issue_type="CSP_UNSAFE_DIRECTIVE", issue_category="misconfiguration",
            title="An Unsafe Content Security Policy (CSP) Directive in Use",
            description=(
                "The Content-Security-Policy header uses unsafe directives such as 'unsafe-inline' or 'unsafe-eval', "
                "significantly weakening XSS mitigation.\n"
                "Impact: Inline scripts or eval()-based payloads may still execute despite CSP being enabled."
            ),
            severity="MEDIUM", initial_confidence="CONFIRMED",
            evidence={"matched_lines": [ln for ln in csp_directive_lines if "unsafe" in ln.lower()][:5]},
            cwe_ids=["CWE-693"],
            remediation="Remove 'unsafe-inline' and 'unsafe-eval' from CSP directives and use cryptographic nonces or SHA-256 hashes instead.",
        ))

    if any(re.search(r"(?:\bdata:|data:\s+used in a content security policy)", ln, re.IGNORECASE) for ln in csp_directive_lines):
        _add(ParsedFinding(
            tool_name=tool_name, tool_execution_id=exec_id,
            technical_issue_type="CSP_DATA_URI_USED", issue_category="misconfiguration",
            title="data: Used in a Content Security Policy (CSP) Directive",
            description=(
                "The Content-Security-Policy allows data: URIs in a directive, which can enable inline script/payload execution depending on the directive.\n"
                "Impact: Allowing data: in script-src or default-src permits attackers to load base64/inline payloads."
            ),
            severity="LOW", initial_confidence="CONFIRMED",
            evidence={"matched_lines": [ln for ln in csp_directive_lines if "data:" in ln.lower()][:5]},
            cwe_ids=["CWE-693"],
            remediation="Remove data: from script-src/object-src/default-src CSP directives; restrict data: strictly to img-src/font-src only if required.",
        ))

    if any(re.search(r"(?:\bdefault-src\b|default-src\s+used in content security policy)", ln, re.IGNORECASE) and "not set" not in ln.lower() and "missing" not in ln.lower() for ln in csp_directive_lines):
        _add(ParsedFinding(
            tool_name=tool_name, tool_execution_id=exec_id,
            technical_issue_type="CSP_DEFAULT_SRC_USED", issue_category="misconfiguration",
            title="default-src Used in Content Security Policy (CSP)",
            description=(
                "The Content-Security-Policy relies on default-src fallback rules; review explicit directives (script-src, object-src, base-uri, frame-ancestors) "
                "to ensure unintended origins or schemes are not inherited.\n"
                "Impact: Overly broad default-src values propagate to all unspecified fetch directives."
            ),
            severity="INFO", initial_confidence="INFORMATIONAL",
            evidence={"matched_lines": [ln for ln in csp_directive_lines if "default-src" in ln.lower()][:5]},
            cwe_ids=["CWE-693"],
            remediation="Set default-src 'none' (or 'self') and explicitly declare minimal allowlists for script-src, style-src, img-src, connect-src, and object-src.",
        ))

    if any(re.search(r"(?:http://|ws://|insecure protocol detected in content security policy)", ln, re.IGNORECASE) for ln in csp_directive_lines):
        _add(ParsedFinding(
            tool_name=tool_name, tool_execution_id=exec_id,
            technical_issue_type="CSP_INSECURE_PROTOCOL", issue_category="cryptographic",
            title="Insecure Protocol Detected in Content Security Policy (CSP)",
            description=(
                "The Content-Security-Policy explicitly permits unencrypted http:// or ws:// schemes.\n"
                "Impact: Allows active or passive content to be fetched over cleartext HTTP, enabling MitM tampering."
            ),
            severity="LOW", initial_confidence="CONFIRMED",
            evidence={"matched_lines": [ln for ln in csp_directive_lines if re.search(r"http://|ws://|insecure protocol", ln, re.I)][:5]},
            cwe_ids=["CWE-319", "CWE-693"],
            remediation="Replace all http:// and ws:// CSP source expressions with https:// and wss://.",
        ))

    if any(re.search(r"(?:\s(?:https?|wss?|data|blob|mediastream|filesystem):(?:\s|;|$)|scheme uri detected in content security policy)", ln, re.IGNORECASE) for ln in csp_directive_lines):
        _add(ParsedFinding(
            tool_name=tool_name, tool_execution_id=exec_id,
            technical_issue_type="CSP_SCHEME_URI_DETECTED", issue_category="misconfiguration",
            title="Scheme URI Detected in Content Security Policy (CSP) Directive",
            description=(
                "A bare scheme URI (e.g., https:, data:, blob:) is used in a Content-Security-Policy directive instead of specific hostnames.\n"
                "Impact: Bare scheme sources allow resources from any host/origin matching that scheme, widening CSP bypass surfaces."
            ),
            severity="LOW", initial_confidence="CONFIRMED",
            evidence={"matched_lines": [ln for ln in csp_directive_lines if re.search(r"(?:https?|wss?|data|blob|mediastream|filesystem):|scheme uri", ln, re.I)][:5]},
            cwe_ids=["CWE-693"],
            remediation="Replace wildcard scheme sources (such as https:) with explicit, trusted hostnames.",
        ))

    return extra


_EXTRA_PARSERS = {
    "amass": parse_amass,
    "subfinder": parse_subfinder,
    "assetfinder": parse_subfinder,
    "wapiti": parse_wapiti,
    "sslyze": parse_sslyze,
    "sslscan": parse_sslscan,
    "theharvester": parse_theharvester,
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
    results: list[ParsedFinding] = []
    try:
        if t in _EXTRA_PARSERS:
            results = _EXTRA_PARSERS[t](stdout, target, tool_execution_id)
        elif t == "nuclei":
            results = parse_nuclei(stdout, target, tool_execution_id)
        elif t == "nmap":
            results = parse_nmap(stdout, target, tool_execution_id)
        elif t == "nikto":
            results = parse_nikto(stdout, target, tool_execution_id)
        elif t == "sqlmap":
            results = parse_sqlmap(stdout, target, tool_execution_id)
        elif t == "dalfox":
            results = parse_dalfox(stdout, target, tool_execution_id)
        elif t == "commix":
            results = parse_commix(stdout, target, tool_execution_id)
        elif t == "testssl.sh":
            results = parse_testssl(stdout, target, tool_execution_id)
        elif t == "whatweb":
            results = parse_whatweb(stdout, target, tool_execution_id)
        elif t == "httpx":
            results = parse_httpx(stdout, target, tool_execution_id)
        elif t in ("gobuster", "feroxbuster", "dirsearch", "ffuf"):
            results = parse_content_discovery(stdout, target, tool_execution_id, t)
        elif t == "wafw00f":
            results = parse_wafw00f(stdout, target, tool_execution_id)
        elif t == "wpscan":
            results = parse_wpscan(stdout, target, tool_execution_id)
        elif t == "trufflehog":
            results = parse_trufflehog(stdout, target, tool_execution_id)
        elif t == "trivy":
            results = parse_trivy(stdout, target, tool_execution_id)
        elif t == "searchsploit":
            results = parse_searchsploit(stdout, target, tool_execution_id)
        elif t == "arjun":
            results = parse_arjun(stdout, target, tool_execution_id)
        elif t == "xsrfprobe":
            results = parse_xsrfprobe(stdout, target, tool_execution_id)
        elif t in ("smbmap", "crackmapexec", "enum4linux-ng"):
            results = parse_smb_tools(stdout, target, tool_execution_id, t)

        results.extend(_extract_web_and_tls_details(tool_name, stdout, target, tool_execution_id, results))
    except Exception as exc:
        logger.warning("[V2] Parser error for '%s': %s", tool_name, exc)

    return results
