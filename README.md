# OWASP Sentinel (`VulnSentinel`)

**OWASP Sentinel** is a full-stack cybersecurity assessment, reconnaissance, and OWASP Top 10 intelligence platform. It combines an async Python/FastAPI assessment engine, a **React 19 + TypeScript + Vite 8** dashboard, an **OWASP V2 15-phase sequential scanning pipeline**, and an integrated **90-tool Kali Linux Docker container (`sentinel_kali`)** with strict scope authorization, SSRF protection, and full large-output persistence.

---

## Architecture & Technology Stack

### Backend
- **Language & Runtime:** Python 3.13
- **API Framework:** FastAPI, Starlette, Uvicorn (ASGI), Pydantic v2
- **Database & ORM:** SQLAlchemy 2.1, Alembic migrations (SQLite for local dev, PostgreSQL 16 in Docker)
- **HTTP & Parsing:** HTTPX (async probing/crawling), Requests (Kali container bridge), BeautifulSoup4
- **Background Tasks & Scheduling:** Celery 5, Celery Beat, Redis 7, Croniter
- **Testing:** `pytest`, `anyio`

### Frontend
- **Framework & Tooling:** React 19, TypeScript, Vite 8, Tailwind CSS v4
- **UI & Visualization:** `react-select`, `lucide-react`, `recharts`, `framer-motion`, `jspdf`, `html2pdf.js`
- **Persistence & Search:** IndexedDB (`sentinel_kali_history_db_v1`) + `localStorage` for full 100k+ line execution history across refreshes, windowed terminal rendering (`+50,000 Lines` / `Show All`), and live output search bars in both the terminal and History modal
- **Dev Proxy:** Vite on `:5173` proxies `/api/*` requests to FastAPI on `http://127.0.0.1:8001`
- **Testing & Linting:** Vitest, Testing Library (`jsdom`), `oxlint`

### Docker & Kali Execution Container
- **App Image (`Dockerfile`):** Multi-stage build (Node 22 frontend build + Python 3.13 runtime on port `8000`)
- **Kali Image (`docker/kali/Dockerfile`):** Unified Kali Linux container (`sentinel_kali`) built on `ghcr.io/zebbern/zebbern-kali-mcp:latest` + SecLists/dirb wordlists + Assetnote DNS wordlist (`/usr/share/wordlists/dns/assetnote-dns.txt`, `2,009,866` deduplicated entries) + `amass-post` + **90 installed pentesting tools** across 9 categories (`nmap`, `rustscan`, `masscan`, `autorecon`, `amass` v5.1.1, `subfinder`, `gobuster`, `feroxbuster`, `ffuf`, `dirsearch`, `nuclei`, `nikto`, `sqlmap`, `wpscan`, `dalfox`, `commix`, `nosqlmap`, `jaeles`, `whatweb`, `wafw00f`, `arjun`, `httpx`, `katana`, `gospider`, `testssl.sh`, `xsrfprobe`, `wapiti`, `sslyze`, `ssrfmap`, `kiterunner`, `inql`, `graphql-cop`, `schemathesis`, `semgrep`, `gitleaks`, `grype`, `osv-scanner`, `cloudfox`, `kubescape`, `hydra`, `john`, `hashcat`, `ghidra`, `trivy`, `prowler`, `exiftool`, etc.)
- **Compose Stack (`docker-compose.yml`):** `web` (`:8000`), `worker`, `beat`, `kali` (`127.0.0.1:5001->5000`, `127.0.0.1:1080->1080`, `JOB_OUTPUT_MAX_LINES=1000000`, `JOB_OUTPUT_MAX_CHARS=134217728`), `redis` (`:6379`), `db` (`:5432`)

---

## Core Capabilities

1. **Target Validation, Scope Control & SSRF Defense**
   - Normalizes and validates URLs, apex domains, subdomains, and `IP:Port` targets within valid TCP port ranges (`1–65535`).
   - Blocks SSRF vectors (cloud metadata endpoints `169.254.169.254`, loopback, and private RFC 1918 ranges unless explicitly authorized) while allowing approved public apex domains without root `A`/`AAAA` records for `amass`.
   - Enforces administrative `ScopeGrant` and `AuthorizedAsset` approval before active assessment.

2. **Kali Pentester Arsenal (`Kali Pentester` — 90 Tools / 9 Categories)**
   - **Command Profiles & Guardrails:** `Default` / `Deep` / `Custom` profiles (`ADVANCED_TOOL_PROFILES`), shell-free `argv` execution, secret redaction (`AWS`, `GitHub`, `JWT`, PEM blocks), async background jobs (`/execute-async`, `/jobs/{id}`, `/jobs/{id}/cancel`), and separate `ALL` / `STDOUT` / `STDERR` views.
   - **100,000+ Line Output & File Downloads:** Hydrates full job logs (`/app/tmp/jobs/<job_id>.log`) and `-o /tmp/...` report outputs (up to `100 MB` parse / `200 MB` download), clears stale `/tmp/subfinder_out.txt` before `subfinder` runs, and lets users preview/download `/tmp/` reports (`xsrfprobe`, `amass`, `subfinder`, `wapiti`, `semgrep`, etc.) directly below the terminal.
   - **Amass v5.1.1 Active + Assetnote Enumeration:** Uses `-active -brute -w /usr/share/wordlists/dns/assetnote-dns.txt -min-for-recursive 2 -max-depth 3` with `maximum_dns_queries: 250`, plus `/usr/local/bin/amass-post` for `asset.db` recovery and wildcard-checked `massdns` discovery on public-suffix zones.
   - **Remote Bridge (Render + Ngrok):** Non-localhost deployments can connect to your local FastAPI backend & Kali container via an Ngrok URL saved in `localStorage`.

3. **OWASP V2 15-Phase Sequential Pipeline & Findings**
   - Orchestrates `90` registered tools sequentially across **15 phases** (`app/services/owasp_v2/`) with intelligent applicability checks, per-tool skip/cancel support, evidence-based verification (`CONFIRMED`, `POTENTIAL`, `INFORMATIONAL`), multi-edition OWASP Top 10 mapping (**2003–2025**), and automatic redirection to **OWASP Findings** when findings are discovered.
   - **OWASP Findings (`FindingsTab`):** Requires explicit target selection from the search bar (never pre-loads an unchosen target's findings on arrival) and supports severity, status, OWASP category, and keyword filtering.

4. **History, Output Search & Compliance Operations**
   - **History (`ScanHistoryTab` + Execution History):** Persists full 78k–500k+ line outputs across page refreshes via IndexedDB and up to `50 MB` per V2 tool stream in backend history, with live search bars and windowed rendering (`+50,000 Lines` / `Show All`).
   - **Taxonomy, Coverage, Schedules, PoC & Audit:** Manages OWASP Top 10 editions (**2003–2025**), **Coverage Matrix**, cron-based **Recurring Scans**, **Proof of Concept** + PDF exports, and an immutable **Audit Trail**.

---

## Dashboard Navigation (10 Active Tabs)

| Section | Tab | Purpose |
| :--- | :--- | :--- |
| **CORE POSTURE** | **Overview** | Executive KPIs, severity breakdown, Top 10 distribution, posture trends |
| **CORE POSTURE** | **Target Assessment** | Target input validation, authorization clearance, OWASP assessment runner |
| **CORE POSTURE** | **Kali Pentester** | 90 Kali tools across 9 categories, 15-phase OWASP V2 pipeline, terminal search & `/tmp` file viewer |
| **CORE POSTURE** | **OWASP Findings** | Target-scoped search/filter findings, inspect evidence, manage lifecycle status |
| **CORE POSTURE** | **History** | OWASP V2 pipeline history & IndexedDB-backed Kali execution history with output search modal |
| **TAXONOMY & COVERAGE** | **Taxonomy Intelligence** | Browse official OWASP Top 10 editions (2003–2025) & ingestion history |
| **TAXONOMY & COVERAGE** | **Coverage Matrix** | Automated vs. partial vs. manual rule coverage per OWASP category |
| **OPERATIONS & AUDIT** | **Recurring Scans** | Cron-based scan schedules (`DAILY`, `WEEKLY`, `MONTHLY`, `CRON`) |
| **OPERATIONS & AUDIT** | **Proof of Concept** | Finding PoC verification, patch diffing, and PDF report export |
| **OPERATIONS & AUDIT** | **Scopes & Audit** | Scope grants, Ngrok tunnel management, and audit log viewer |

---

## How to Run (Windows 11 / Local Dev)

### Prerequisites
- Python 3.11+ (tested on Python 3.13)
- Node.js 20+
- Docker Desktop (required for the `sentinel_kali` 90-tool container)

### 1. Start the Kali Docker Container
```powershell
docker compose build kali
docker compose up -d kali
```
Verify it is healthy at `http://127.0.0.1:5001/live`.

### 2. Install Backend & Frontend Dependencies
```powershell
python -m pip install -r requirements.txt

cd frontend
npm.cmd install
cd ..
```

### 3. Run in Dual Development Mode (Recommended for Development)
- **Terminal 1 — FastAPI Backend (`:8001`):**
  ```powershell
  python -m uvicorn app.main:app --host 127.0.0.1 --port 8001 --reload
  ```
- **Terminal 2 — Vite React UI (`:5173`):**
  ```powershell
  cd frontend
  npm.cmd run dev
  ```
Open:
- **React Web Dashboard:** `http://localhost:5173/`
- **FastAPI Swagger Docs:** `http://127.0.0.1:8001/docs`
- **ReDoc:** `http://127.0.0.1:8001/redoc`

### 4. Unified Production Build (`:8000`) or Full Docker Compose Stack
```powershell
# Build frontend and serve everything via FastAPI (app/main.py)
cd frontend
npm.cmd run build
cd ..
python -m uvicorn app.main:app --host 0.0.0.0 --port 8000

# OR run the full 6-service Docker stack (web, worker, beat, kali, redis, db)
docker compose up -d --build
```

---

## Verification Commands

```powershell
# OWASP V2 Pipeline, Kali Arsenal (90 tools), Amass, XSRFProbe & 100k+ Subfinder suite
python -m pytest tests/test_owasp_v2_pipeline.py -v

# Path Finder & route safeguards pytest suite
python -m pytest tests/test_route_checker.py tests/test_path_finder_safeguards.py -v

# Frontend TypeScript check & production Vite build
cmd /c "cd frontend && npx tsc -b && npm run build"

# Frontend Vitest suite
cd frontend
npm.cmd run test
```
