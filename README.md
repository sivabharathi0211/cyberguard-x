# CYBERGUARD X

### Integrated Cyber Defence and Offensive Security Validation Suite

**CYBERGUARD X** is a full-stack cybersecurity posture management, vulnerability assessment, safe authorised simulation, detection validation, and remediation tracking platform built with **Golang (Gin + GORM + SQLite)** and **React (Vite + TypeScript + Tailwind CSS + Recharts)**.

![CYBERGUARD X Dashboard](docs/screenshots/dashboard.png)

---

## Table of Contents

- [Features](#features)
- [Architecture](#architecture)
- [Technology Stack](#technology-stack)
- [Screenshots](#screenshots)
- [Prerequisites](#prerequisites)
- [Quick Start with Docker (Recommended)](#quick-start-with-docker-recommended)
- [Local Installation & Running Manually](#local-installation--running-manually)
- [Database Setup & Migrations](#database-setup--migrations)
- [Demo Login Credentials](#demo-login-credentials)
- [How to Use Each Module](#how-to-use-each-module)
- [Sample Data Files](#sample-data-files)
- [API Documentation](#api-documentation)
- [Testing & Quality Checks](#testing--quality-checks)
- [Security Guardrails & Limitations](#security-guardrails--limitations)
- [Publishing to GitHub](#publishing-to-github)
- [Troubleshooting](#troubleshooting)

---

## Features

1. **Authentication & RBAC (`Admin`, `Security Analyst`, `Viewer`)**
   - JWT authentication (`HS256`), `bcrypt` password hashing, protected frontend routes, backend auth & role middleware, password change flow, and demo account warnings.
2. **Live Security Dashboard**
   - Real-time SQLite database aggregations: Total Assets, Total/Critical/High Vulnerabilities, Safe Simulations, Detection Success Rate, Pending & Overdue Remediation Tasks, Overall CyberGuard Risk Priority Score, Severity Distribution chart, Risk Trend chart, Remediation Progress chart, Top 5 Vulnerable Assets, Recent Security Events, and Recent Scans.
3. **Asset Management**
   - Full CRUD inventory (`Server`, `Workstation`, `Network Device`, `Database`, `Web Application`, `Cloud Asset`), IP/hostname validation, search, filter, sort, pagination, authorised-lab flagging, and authorised private-network Nmap discovery / Nmap XML (`-oX`) import.
4. **Vulnerability Assessment**
   - Manual finding entry, CSV / JSON / Greenbone OpenVAS XML report import, automatic CVSS v3 severity calculation (`Critical: 9.0–10.0`, `High: 7.0–8.9`, `Medium: 4.0–6.9`, `Low: 0.1–3.9`, `None: 0.0`), and explicit separation of missing (`Unrated`) CVSS scores from `0.0`.
5. **Authorised Security Simulations (Safe Lab-Only)**
   - Non-destructive synthetic telemetry generator strictly locked to explicitly authorised non-public lab assets and confirmed by an Admin or Security Analyst. Never executes real exploits, never targets public IPs, and generates unique correlation `Test ID`s (`SIM-YYYY-XXXXXXXX`).
6. **Detection Validation**
   - Imports sample CSV/JSON security events, matches `test_id`s against simulation exercises, computes detection coverage (`Detected` vs `Missed`) and detection delay in seconds, and clearly distinguishes imported telemetry batches from live endpoint monitoring.
7. **Risk Analytics**
   - Transparent, configurable **CyberGuard Risk Priority Score (0–100)** combining CVSS severity, asset business criticality, and unresolved remediation exposure (explicitly distinct from official CVSS).
8. **Remediation Management**
   - Task creation, owner assignment, due-date SLA tracking, overdue filtering, notes, and automatic status synchronization (`Open`, `In Progress`, `Resolved`, `Accepted Risk`).
9. **PDF & CSV Report Generation**
   - Server-side PDF (using `go-pdf/fpdf`) and CSV generation across 6 report templates: *Executive Security Summary*, *Asset Inventory Report*, *Vulnerability Assessment Report*, *Security Simulation Report*, *Detection Validation Report*, and *Remediation Report*.
10. **Audit Logs & Platform Settings**
    - Immutable audit trail of logins, logouts, CRUD operations, imports, simulation runs, and report exports, plus configurable risk weights and RBAC user management.

---

## Architecture

```text
+-----------------------------------+        HTTP /api/*         +----------------------------------------+
|  React + Vite + TypeScript UI     |  ----------------------->  |  Golang + Gin REST API (:8080)         |
|  - Tailwind SOC Dark Theme        |   (Vite Dev Proxy / Nginx) |  - JWT Auth & RBAC Middleware          |
|  - Recharts & Lucide Icons        |                            |  - Simulation Safety Guardrails        |
|  - Axios Interceptor              |                            |  - CSV / JSON / OpenVAS / Nmap Parsers |
+-----------------------------------+                            |  - PDF & CSV Report Generator          |
                                                                 +-------------------+--------------------+
                                                                                     |
                                                                                     v
                                                                 +----------------------------------------+
                                                                 |  SQLite Database via GORM              |
                                                                 |  - 11 Migrated Tables + Seeded Demo    |
                                                                 |  - Local Disk / Docker Persistent Vol  |
                                                                 +----------------------------------------+
```

---

## Technology Stack

- **Frontend:** React 18, Vite 5, TypeScript, Tailwind CSS 3, Recharts, Lucide React, Axios, React Router
- **Backend:** Go 1.26, Gin Web Framework, GORM ORM, Pure-Go SQLite (`glebarez/sqlite`), `golang-jwt/jwt/v5`, `bcrypt`, `go-pdf/fpdf`
- **Security Integrations:** Nmap (`-sT -Pn` private-target discovery or `-oX` XML import), Greenbone/OpenVAS XML import, CSV/JSON vulnerability & security-event importers
- **Containerization:** Docker & Docker Compose (Alpine multi-stage builds with Nmap bundled in the backend container)

---

## Screenshots

| SOC Dashboard | Asset Management |
| :---: | :---: |
| ![Dashboard](docs/screenshots/dashboard.png) | ![Assets](docs/screenshots/assets.png) |

| Vulnerability Assessment | Remediation Management |
| :---: | :---: |
| ![Vulnerabilities](docs/screenshots/vulnerabilities.png) | ![Remediation](docs/screenshots/remediation.png) |

| Authorised Security Simulations | Detection Validation |
| :---: | :---: |
| ![Simulations](docs/screenshots/simulations.png) | ![Detections](docs/screenshots/detections.png) |

| Risk Analytics | PDF & CSV Reports |
| :---: | :---: |
| ![Analytics](docs/screenshots/analytics.png) | ![Reports](docs/screenshots/reports.png) |

| Audit Logs | Platform Settings |
| :---: | :---: |
| ![Audit Logs](docs/screenshots/audit_logs.png) | ![Settings](docs/screenshots/settings.png) |

---

## Prerequisites

Choose **either** Docker (simplest) or Manual Local Setup:

- **For Docker:** Docker Engine / Docker Desktop & Docker Compose v2+
- **For Manual Local Run:**
  - Go `1.22+` (tested with `Go 1.26.2`)
  - Node.js `20+` & npm `10+`
  - *(Optional)* `nmap` CLI on `PATH` for live local private-network discovery (XML import works without `nmap`)

---

## Quick Start with Docker (Recommended)

Docker Compose builds both services, pre-installs `nmap` in the backend container, initializes & seeds SQLite automatically, and serves the app at `http://localhost:3000`.

```bash
git clone https://github.com/<YOUR_USERNAME>/cyberguard-x.git
cd cyberguard-x

# Optional: set a custom JWT secret
# export JWT_SECRET="replace-with-strong-random-secret"

docker compose up --build -d
```

- **Web Console:** `http://localhost:3000`
- **Backend Health Check:** `http://localhost:8080/api/health`
- **Stop Containers:** `docker compose down` (add `-v` to wipe and reset the SQLite volume)

---

## Local Installation & Running Manually

### 1. Start the Golang Backend

```bash
cd cyberguard-x/backend
cp .env.example .env    # On Windows PowerShell: Copy-Item .env.example .env
go mod download
go run ./cmd/server
```

The backend automatically runs SQLite migrations, seeds initial demo data if the database is empty, and listens on `http://localhost:8080`.

### 2. Start the React Frontend

Open a second terminal:

```bash
cd cyberguard-x/frontend
npm install
npm run dev
```

Open **`http://localhost:5173`** in your browser. Vite proxies `/api/*` requests directly to `http://localhost:8080`.

---

## Database Setup & Migrations

Migrations run automatically on startup via `backend/migrations/migrate.go` (`PRAGMA foreign_keys = ON;` + `GORM AutoMigrate`).  
Initial demo records are seeded automatically once on first run via `backend/migrations/seed.go`.  
For full schema details, see [docs/DATABASE_AND_MIGRATIONS.md](docs/DATABASE_AND_MIGRATIONS.md).

To reset the local SQLite database:

```bash
rm backend/cyberguard.db   # Restart the backend to recreate & re-seed
```

---

## Demo Login Credentials

> **IMPORTANT SECURITY NOTICE:** These seeded credentials are for **local evaluation and demonstration only**. Change passwords immediately before sharing or deploying in any non-isolated environment. The `admin` account is flagged `must_change_password = true` until updated in **Settings**.

| Role | Username | Password | Permissions |
| :--- | :--- | :--- | :--- |
| **Admin** | `admin` | `CyberGuard@2026!` | Full access: CRUD, simulations, imports, reports, settings, user management |
| **Security Analyst** | `analyst` | `Analyst@2026!` | Create/edit assets, vulnerabilities, scans, simulations, detection imports, remediation, reports |
| **Viewer** | `viewer` | `Viewer@2026!` | Read-only access to dashboards, inventories, analytics, reports, and audit logs |

---

## How to Use Each Module

1. **Login:** Sign in on `/login` (quick-fill demo buttons are provided for local evaluation).
2. **Dashboard:** Review real-time posture metrics, severity breakdown, risk trend, top 5 vulnerable assets, and remediation progress.
3. **Asset Management:** Add/edit/delete assets, search/filter by type & criticality, mark private lab systems as *Authorised Lab Assets*, and import Nmap XML (`sample-data/sample-nmap-scan.xml`) or run local private-range Nmap discovery.
4. **Vulnerability Assessment:** Add manual vulnerabilities or upload `sample-data/sample-vulnerabilities.csv`, `sample-vulnerabilities.json`, or `sample-openvas-report.xml`. Update remediation statuses inline.
5. **Security Simulations:** Select an explicitly authorised lab asset, choose one of the 5 safe synthetic scenarios, check the authorisation confirmation box, and click **Execute Safe Simulation** to generate a synthetic `SecurityEvent` and unique `Test ID`.
6. **Detection Validation:** Upload `sample-data/sample-security-events.json` or `sample-security-events.csv` (or match your own simulation `Test ID`) to validate detection coverage and delay.
7. **Risk Analytics:** Inspect the documented CyberGuard Risk Priority Score formula, asset risk rankings, and unresolved exposure charts.
8. **Remediation Management:** Create and update remediation tasks with assignees, priorities, due dates, and notes.
9. **Reports:** Select any of the 6 report templates, pick **PDF** or **CSV**, generate, and download.
10. **Audit Logs & Settings:** Search all recorded platform actions, update your password, adjust risk weights (Admin), or create RBAC users (Admin).

---

## Sample Data Files

Ready-to-upload files are included in `sample-data/`:

- `sample-data/sample-vulnerabilities.csv` — CSV vulnerability import sample (includes an unrated finding without CVSS)
- `sample-data/sample-vulnerabilities.json` — JSON vulnerability import sample
- `sample-data/sample-openvas-report.xml` — Greenbone/OpenVAS XML report sample
- `sample-data/sample-nmap-scan.xml` — Nmap `-oX` XML host discovery sample
- `sample-data/sample-security-events.csv` — CSV SIEM sample events matching seeded simulation Test IDs
- `sample-data/sample-security-events.json` — JSON EDR sample event matching `SIM-2026-PROC-1003`

---

## API Documentation

Complete endpoint reference is documented in [docs/API.md](docs/API.md).

---

## Testing & Quality Checks

### Backend Tests, Vet & Formatting

```bash
cd backend
gofmt -l .
go vet ./...
go test -v ./...
```

Tests cover authentication & RBAC, asset CRUD & IP validation, CVSS severity calculation (including missing vs `0.0`), CSV/JSON/OpenVAS/Nmap parsers, simulation guardrails, detection matching, risk score calculation, and PDF/CSV report generation & download.

### Frontend Type-Check & Production Build

```bash
cd frontend
npm run build
```

---

## Security Guardrails & Limitations

- **Simulations are strictly synthetic:** Simulations never execute real exploits, credential theft, persistence, ransomware, or data exfiltration, and are blocked for public IPs or assets not marked `is_authorised_lab = true`.
- **Imported telemetry vs live monitoring:** Detection Validation correlates *imported* CSV/JSON security-event batches against simulation Test IDs; CYBERGUARD X does not claim continuous live endpoint/network monitoring unless integrated externally.
- **Nmap dependency:** Live Nmap execution requires the `nmap` binary on `PATH` (bundled in Docker). On local hosts without Nmap, the UI gracefully reports unavailability and offers Nmap XML import.
- **Custom Risk Priority Score:** The 0–100 score in Risk Analytics is a project-specific prioritization metric and is not an official CVSS score.

---

## Publishing to GitHub

See [docs/DOCKER_AND_GITHUB_GUIDE.md](docs/DOCKER_AND_GITHUB_GUIDE.md) for step-by-step Git initialization and GitHub push instructions.

---

## Troubleshooting

- **`Nmap binary is not installed` on bare-metal Windows/Linux:** Install Nmap from `https://nmap.org/download.html`, use the **Import Nmap XML** button with `sample-data/sample-nmap-scan.xml`, or run via `docker compose up --build`.
- **Port `8080` or `5173` / `3000` already in use:** Update `PORT` in `backend/.env` or port mappings in `docker-compose.yml`.
- **Reset demo credentials / database:** Stop the backend, delete `backend/cyberguard.db` (or run `docker compose down -v`), and restart.
