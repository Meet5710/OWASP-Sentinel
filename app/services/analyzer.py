"""OWASP Sentinel - Exhaustive 76-Tool Output Analyzer (Layer 1).

Maps raw tool outputs across all 76 Kali tools into deduplicated OWASP Top 10 (A01-A10) findings.
"""

import re


def analyze_owasp_outputs(raw_results: dict, target: str) -> list[dict]:
    findings = []
    lower_results = {k: v.lower() for k, v in raw_results.items() if isinstance(v, str)}

    # --- A01: Broken Access Control ---
    if "nmap" in lower_results and any(f"{p}/tcp" in lower_results["nmap"] for p in ["21", "23", "3389", "2049", "111"]):
        findings.append({"owasp_id": "A01", "title": "Insecure Service Exposed", "evidence": "Nmap found open FTP/Telnet/RDP/NFS/RPC port"})
    if "masscan" in lower_results and any(f"{p}/tcp" in lower_results["masscan"] for p in ["21", "23", "3389"]):
        findings.append({"owasp_id": "A01", "title": "Insecure Service Exposed", "evidence": "Masscan found open insecure port"})
    for tool in ["gobuster", "feroxbuster", "ffuf", "dirsearch", "dirb"]:
        if tool in lower_results and any(k in lower_results[tool] for k in [".git", ".env", "backup.zip", "config.php", "id_rsa"]):
            findings.append({"owasp_id": "A01", "title": "Sensitive File Exposed", "evidence": f"{tool} found a sensitive file"})
    for tool in ["nuclei", "nikto", "zap-cli"]:
        if tool in lower_results and any(k in lower_results[tool] for k in ["directory listing", "index of /", "ssrf", "idor", "unauthorized", "bypass"]):
            findings.append({"owasp_id": "A01", "title": "Access Control Flaw", "evidence": f"Found by {tool}"})
    for tool in ["smbmap", "enum4linux-ng", "crackmapexec", "showmount"]:
        if tool in lower_results and any(k in lower_results[tool] for k in ["anonymous login", "read access", "read/write", "null session"]):
            findings.append({"owasp_id": "A01", "title": "Unauthenticated Share Access", "evidence": f"{tool} found anonymous access"})

    # --- A02: Security Misconfiguration ---
    if "nikto" in lower_results:
        if "missing" in lower_results["nikto"] and "header" in lower_results["nikto"]:
            findings.append({"owasp_id": "A02", "title": "Missing Security Headers", "evidence": "Nikto detected missing headers"})
        if any(k in lower_results["nikto"] for k in ["default file", "debug mode", "server-status", "config.inc"]):
            findings.append({"owasp_id": "A02", "title": "Default Config/Debug Mode", "evidence": "Nikto found default files or debug mode"})
    if "testssl.sh" in lower_results and any(k in lower_results["testssl.sh"] for k in ["weak cipher", "tls 1.0", "tls 1.1", "expired certificate", "self-signed"]):
        findings.append({"owasp_id": "A02", "title": "Weak TLS/SSL Config", "evidence": "Testssl found weak ciphers/protocols"})
    if "nmap" in lower_results and any(k in lower_results["nmap"] for k in ["http-vuln-cve2017-5638", "http-default-accounts"]):
        findings.append({"owasp_id": "A02", "title": "Vulnerable Service Misconfiguration", "evidence": "Nmap script triggered"})
    for tool in ["wafw00f", "whatweb"]:
        if tool in lower_results and "waf" in lower_results[tool] and "nuclei" in lower_results and "critical" in lower_results["nuclei"]:
            findings.append({"owasp_id": "A02", "title": "Misconfigured WAF", "evidence": f"WAF detected by {tool} but Nuclei bypassed it"})

    # --- A03: Software Supply Chain Failures ---
    for tool in ["nmap", "nuclei", "searchsploit"]:
        if tool in raw_results and isinstance(raw_results[tool], str):
            cves = re.findall(r'CVE-\d{4}-\d{4,}', raw_results[tool], re.IGNORECASE)
            if cves:
                findings.append({"owasp_id": "A03", "title": "Known CVE Found", "evidence": f"Found {cves[0]} in {tool}"})
    if "searchsploit" in lower_results and "exploit title" in lower_results["searchsploit"]:
        findings.append({"owasp_id": "A03", "title": "Public Exploit Exists", "evidence": "Searchsploit found an exploit"})
    if "whatweb" in lower_results and any(k in lower_results["whatweb"] for k in ["apache/2.2", "nginx/1.1", "php/5.", "wordpress/4.", "iis/6.0"]):
        findings.append({"owasp_id": "A03", "title": "Outdated Software Version", "evidence": "Whatweb found outdated versions"})
    if "trivy" in lower_results and ("vulnerability" in lower_results["trivy"] or "cve" in lower_results["trivy"]):
        findings.append({"owasp_id": "A03", "title": "Container Vulnerability", "evidence": "Trivy found CVEs in container"})

    # --- A04: Cryptographic Failures ---
    if "testssl.sh" in lower_results and any(k in lower_results["testssl.sh"] for k in ["heartbleed", "robot", "sweet32", "sslv3", "md5", "rc4"]):
        findings.append({"owasp_id": "A04", "title": "Cryptographic Flaw", "evidence": "Testssl found severe crypto flaws"})
    if "jwt-tool" in lower_results and any(k in lower_results["jwt-tool"] for k in ["none algorithm", "weak secret", "algorithm confusion"]):
        findings.append({"owasp_id": "A04", "title": "JWT Crypto Failure", "evidence": "JWT-Tool found weak algorithms"})
    if "nmap" in lower_results and "443/tcp" in lower_results["nmap"] and "80/tcp" in lower_results["nmap"]:
        findings.append({"owasp_id": "A04", "title": "No HTTPS Redirect", "evidence": "Nmap found both port 80 and 443 open"})

    # --- A05: Injection ---
    if "sqlmap" in lower_results and "parameter:" in lower_results["sqlmap"]:
        findings.append({"owasp_id": "A05", "title": "SQL Injection", "evidence": "SQLmap confirmed injection"})
    if "nosqlmap" in lower_results and ("inject" in lower_results["nosqlmap"] or "vulnerable" in lower_results["nosqlmap"]):
        findings.append({"owasp_id": "A05", "title": "NoSQL Injection", "evidence": "NoSQLMap confirmed injection"})
    if "dalfox" in lower_results and ("[vuln]" in lower_results["dalfox"] or "xss" in lower_results["dalfox"]):
        findings.append({"owasp_id": "A05", "title": "Cross-Site Scripting (XSS)", "evidence": "Dalfox confirmed XSS"})
    if "commix" in lower_results and ("command injection" in lower_results["commix"] or "shell spawned" in lower_results["commix"]):
        findings.append({"owasp_id": "A05", "title": "Command Injection", "evidence": "Commix confirmed OS command injection"})
    for tool in ["nikto", "nuclei", "zap-cli", "wpscan"]:
        if tool in lower_results and any(k in lower_results[tool] for k in ["sql", "injection", "xss", "cross-site", "template injection", "lfi", "rfi"]):
            findings.append({"owasp_id": "A05", "title": "Injection Flaw", "evidence": f"Found by {tool}"})

    # --- A06: Insecure Design ---
    if "nuclei" in lower_results and any(k in lower_results["nuclei"] for k in ["rate-limit-bypass", "captcha-bypass", "default-login"]):
        findings.append({"owasp_id": "A06", "title": "Business Logic Flaw", "evidence": "Nuclei found logic bypass"})
    if "arjun" in lower_results and "parameters found" in lower_results["arjun"]:
        findings.append({"owasp_id": "A06", "title": "Hidden Parameters", "evidence": "Arjun found hidden parameters"})

    # --- A07: Authentication Failures ---
    for tool in ["hydra", "medusa", "patator", "crackmapexec", "evil-winrm"]:
        if tool in lower_results and ("login:" in lower_results[tool] or "password:" in lower_results[tool] or "valid credentials" in lower_results[tool]):
            findings.append({"owasp_id": "A07", "title": "Weak Authentication", "evidence": f"Successful brute-force via {tool}"})
    if "nikto" in lower_results and "admin" in lower_results["nikto"] and "https" not in lower_results["nikto"]:
        findings.append({"owasp_id": "A07", "title": "Insecure Login Page", "evidence": "Admin page found without HTTPS"})
    if "wpscan" in lower_results and "weak password" in lower_results["wpscan"]:
        findings.append({"owasp_id": "A07", "title": "WordPress Weak Password", "evidence": "WPScan found weak credentials"})

    # --- A08: Software or Data Integrity Failures ---
    if "trufflehog" in lower_results and ("found verified" in lower_results["trufflehog"] or "found unverified" in lower_results["trufflehog"]):
        findings.append({"owasp_id": "A08", "title": "Secrets Exposed", "evidence": "Trufflehog found secrets/keys"})
    if "nuclei" in lower_results and any(k in lower_results["nuclei"] for k in ["unsigned", "insecure deserialization", "sri missing"]):
        findings.append({"owasp_id": "A08", "title": "Integrity Failure", "evidence": "Nuclei found deserialization or SRI issues"})
    if "nmap" in lower_results and "6379/tcp" in lower_results["nmap"]:
        findings.append({"owasp_id": "A08", "title": "Unauthenticated Redis", "evidence": "Port 6379 open"})

    # --- A09: Security Logging and Alerting Failures ---
    if "wafw00f" in lower_results and "sqlmap" in lower_results:
        if "waf" in lower_results["wafw00f"] and "parameter:" in lower_results["sqlmap"]:
            findings.append({"owasp_id": "A09", "title": "Ineffective Alerting/WAF", "evidence": "WAF detected but SQLmap bypassed it"})
    if "nuclei" in lower_results and "log4j" in lower_results["nuclei"]:
        findings.append({"owasp_id": "A09", "title": "Blind Outbound Request", "evidence": "Log4j found, indicating no outbound monitoring"})

    # --- A10: Mishandling of Exceptional Conditions ---
    for tool in ["nikto", "nuclei", "zap-cli", "commix"]:
        if tool in lower_results and any(k in lower_results[tool] for k in ["stack trace", "internal server error", "error 500", "debug mode", "database error", "php notice", "python traceback"]):
            findings.append({"owasp_id": "A10", "title": "Error Disclosure", "evidence": f"Found in {tool}"})

    # Deduplicate identical findings
    unique_findings = []
    seen = set()
    for f in findings:
        identifier = (f["owasp_id"], f["title"])
        if identifier not in seen:
            seen.add(identifier)
            unique_findings.append(f)

    return unique_findings

