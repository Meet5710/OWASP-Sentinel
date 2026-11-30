# Optional Greenbone Community Edition (OpenVAS) Integration Profile

Greenbone Community Edition (formerly OpenVAS) is an independent **distributed multi-container vulnerability management stack** and **MUST NOT** be installed inside `sentinel_kali`.

## Why It Is Left Optional / Pending on Current Host

Measured host environment at integration time:
- Host Windows RAM: **15.79 GB Total**, **~3.93 GB Free** (WSL2 container pool: ~7.8 GB)
- Host Disk `C:`: **16.43 GB Free** (`E:` **18.82 GB Free**)

Official Greenbone Community Containers hardware requirements (`https://greenbone.github.io/docs/latest/22.4/container/index.html`):
- **Minimum**: 2 CPU cores, **4 GB RAM**, **20 GB free disk**
- **Recommended**: 4 CPU cores, **8 GB RAM**, **60 GB free disk**

Simultaneous execution alongside `sentinel_kali`, `sentinel_metasploit`, Redis, PostgreSQL/SQLite, FastAPI, and React exceeds safe free RAM (`3.93 GB`) and `C:` free disk (`16.43 GB`) during NVT/SCAP/CERT feed synchronization. Accordingly, OpenVAS / GVM is **not registered as an active tool** in `TOOL_REGISTRY` and is provided here as an optional standalone Docker Compose stack for higher-resource deployments.

## Included Service Architecture

- `pg-gvm`: PostgreSQL database with `pg-gvm` extension for vulnerability data
- `redis-server`: Redis cache shared by `ospd-openvas` and `notus-scanner`
- `mqtt-broker`: Eclipse Mosquitto broker for Notus advisories
- `ospd-openvas`: OpenVAS scanner daemon
- `notus-scanner`: Local security check (LSC) scanner
- `gvmd`: Greenbone Vulnerability Manager daemon (GMP API over `/run/gvmd/gvmd.sock` or TCP)
- `gsad`: Greenbone Security Assistant web UI (`http://127.0.0.1:9392`)
- Feed data containers: `vulnerability-tests`, `notus-data`, `scap-data`, `cert-bund-data`, `dfn-cert-data`, `data-objects`, `report-formats`

## Usage When Sufficient Host Resources Are Available (>= 8 GB Free RAM, >= 30 GB Free Disk)

```bash
docker compose -f docker/greenbone/docker-compose.yml pull
docker compose -f docker/greenbone/docker-compose.yml up -d
```

Wait 10–30 minutes for initial `gvmd` and NVT feed synchronization before running GMP scans via `gvm-tools`.

