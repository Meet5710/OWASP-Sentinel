#!/usr/bin/env python3
"""Collect and verify OWASP Amass + asset.db + active Assetnote DNS results."""
import json
import os
import random
import re
import socket
import sqlite3
import subprocess
import sys

if len(sys.argv) < 5:
    sys.exit(0)

DOMAIN = sys.argv[1].strip().lower()
OUT_PATH = sys.argv[2]
SUBS_RAW = sys.argv[3]
ENUM_LOG = sys.argv[4]
WORDLIST = sys.argv[5] if len(sys.argv) > 5 else "/usr/share/wordlists/dns/assetnote-dns.txt"
ASSET_DB = "/root/.config/amass/asset.db"
HOST_RE = re.compile(r"^[a-z0-9](?:[a-z0-9\-_]{0,61}[a-z0-9])?(?:\.[a-z0-9\-_]+)+$")
IP_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$|^[0-9a-fA-F:]+:[0-9a-fA-F:]*$")

records: dict[str, dict] = {}
asn_lines: list[str] = []


def add_host(h: str, ips: list[str] | None = None, src: str = "") -> None:
    h = h.strip(".,;()[]").lower()
    if not h or not (h == DOMAIN or h.endswith("." + DOMAIN)):
        return
    if not HOST_RE.match(h):
        return
    rec = records.setdefault(h, {"ips": set(), "src": src})
    if src and not rec["src"]:
        rec["src"] = src
    for ip in (ips or []):
        ip = ip.strip(".,;()[]")
        if IP_RE.match(ip):
            rec["ips"].add(ip)


# 1. Parse `amass subs -show -ip` output + ASN summary
if os.path.isfile(SUBS_RAW):
    with open(SUBS_RAW, "r", encoding="utf-8", errors="ignore") as f:
        for raw in f:
            ln = raw.strip()
            if not ln or ln.startswith(("OWASP Amass", "---", "No names")) or "names discovered" in ln:
                continue
            if ln.startswith("ASN:"):
                if ln not in asn_lines:
                    asn_lines.append(ln)
                continue
            parts = ln.split()
            if parts:
                add_host(parts[0], [p for p in parts[1:] if IP_RE.match(p.strip(".,;()[]"))], "")

# 2. Recover subdomains from Amass session log & asset.db for this domain
if os.path.isfile(ENUM_LOG):
    with open(ENUM_LOG, "r", encoding="utf-8", errors="ignore") as f:
        for raw in f:
            raw = raw.strip()
            if not raw.startswith("{"):
                continue
            try:
                ev = json.loads(raw)
            except Exception:
                continue
            frm = str(ev.get("from") or "").strip().lower()
            to = str(ev.get("to") or "").strip().lower()
            if ev.get("relation") == "dns_record":
                if (frm == DOMAIN or frm.endswith("." + DOMAIN)) and IP_RE.match(to):
                    add_host(frm, [to], "Amass-DNS")
                elif to == DOMAIN or to.endswith("." + DOMAIN):
                    add_host(to, [], "Amass-DNS")
            for cand in (frm, to):
                if cand.endswith("." + DOMAIN):
                    add_host(cand, [], "Amass-DNS")

if os.path.isfile(ASSET_DB):
    try:
        conn = sqlite3.connect(ASSET_DB, timeout=5)
        cur = conn.cursor()
        rows = cur.execute(
            "SELECT fqdn FROM fqdn WHERE (fqdn = ? OR fqdn LIKE ?) AND updated_at >= datetime('now', '-5 minutes')",
            (DOMAIN, f"%.{DOMAIN}"),
        ).fetchall()
        for (fqdn,) in rows:
            if fqdn:
                add_host(str(fqdn), [], "Amass-DB")
        conn.close()
    except Exception:
        pass

# 3. If Amass found fewer than 5 subdomains (e.g., public-suffix targets like gov.pk),
#    run wildcard-checked active DNS enumeration against Assetnote DNS wordlist using massdns.
sub_count = sum(1 for h in records if h != DOMAIN)
if sub_count < 5 and os.path.isfile(WORDLIST):
    res_file = "/tmp/.amass_resolvers.txt"
    wc_file = "/tmp/.amass_wc.txt"
    q_file = "/tmp/.amass_queries.txt"
    try:
        with open(res_file, "w", encoding="utf-8") as rf:
            rf.write("8.8.8.8\n1.1.1.1\n9.9.9.9\n")

        nonce = f"{random.getrandbits(48):012x}"
        with open(wc_file, "w", encoding="utf-8") as wf:
            wf.write(f"sentinel-wc-a-{nonce}.{DOMAIN}\nsentinel-wc-b-{nonce}.{DOMAIN}\n")
        wc_ips: set[str] = set()
        wc_proc = subprocess.run(
            ["massdns", "-r", res_file, "-t", "A", "-o", "S", "-q", "-s", "20", wc_file],
            capture_output=True, text=True, timeout=10,
        )
        for line in wc_proc.stdout.splitlines():
            cols = line.split()
            if len(cols) >= 3 and cols[1] == "A" and IP_RE.match(cols[2]):
                wc_ips.add(cols[2])

        seen_labels: set[str] = set()
        with open(WORDLIST, "r", encoding="utf-8", errors="ignore") as wf, open(q_file, "w", encoding="utf-8") as qf:
            for line in wf:
                lbl = line.strip().lower().strip(".")
                if not lbl or lbl in seen_labels or " " in lbl:
                    continue
                seen_labels.add(lbl)
                qf.write(f"{lbl}.{DOMAIN}\n")
                if len(seen_labels) >= 10000:
                    break

        md_proc = subprocess.run(
            ["massdns", "-r", res_file, "-t", "A", "-o", "S", "-q", "-s", "150", q_file],
            capture_output=True, text=True, timeout=45,
        )
        temp_hits: dict[str, set[str]] = {}
        for line in md_proc.stdout.splitlines():
            cols = line.split()
            if len(cols) >= 3 and cols[1] in ("A", "AAAA"):
                fq = cols[0].rstrip(".").lower()
                ip = cols[2].strip()
                if IP_RE.match(ip):
                    temp_hits.setdefault(fq, set()).add(ip)

        for fq, ips in temp_hits.items():
            non_wc = {ip for ip in ips if ip not in wc_ips}
            if non_wc:
                add_host(fq, sorted(non_wc), "Assetnote-DNS")
    except Exception:
        pass
    finally:
        for p in (res_file, wc_file, q_file):
            try:
                os.remove(p)
            except OSError:
                pass

# Best-effort IP enrichment for up to 25 Amass-DB/log entries missing an IP
socket.setdefaulttimeout(1.5)
missing_ip_hosts = [h for h, v in records.items() if h != DOMAIN and not v["ips"]][:25]
for h in missing_ip_hosts:
    try:
        infos = socket.getaddrinfo(h, None, socket.AF_INET)
        for info in infos:
            ip = info[4][0]
            if IP_RE.match(ip):
                records[h]["ips"].add(ip)
    except Exception:
        pass

lines_out: list[str] = []
for h in sorted(records.keys()):
    ips = sorted(records[h]["ips"])
    if h == DOMAIN and not ips:
        continue
    src = records[h]["src"]
    ip_str = (" " + " ".join(ips)) if ips else ""
    if src:
        lines_out.append(f"[{src}] {h}{ip_str}")
    else:
        lines_out.append(f"{h}{ip_str}")

if asn_lines:
    lines_out.append("")
    lines_out.extend(asn_lines)

with open(OUT_PATH, "w", encoding="utf-8") as out_f:
    if lines_out:
        out_f.write("\n".join(lines_out) + "\n")

