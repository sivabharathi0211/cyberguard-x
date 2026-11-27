# CYBERGUARD X — Client Handover & Complete Technical Documentation

**Product:** CYBERGUARD X — Integrated Cyber Defence and Offensive Security Validation Suite  
**Version:** 1.0.0 (MVP Delivery)  
**Document Purpose:** Complete client-ready operational, architectural, deployment, database, and API reference guide.

---

## Table of Contents

1. [Executive Summary & Business Purpose](#1-executive-summary--business-purpose)
2. [Operational Impact (Before vs. After Adoption)](#2-operational-impact-before-vs-after-adoption)
3. [Stakeholders, User Roles & Access Matrix](#3-stakeholders-user-roles--access-matrix)
4. [System Architecture & Technology Stack](#4-system-architecture--technology-stack)
5. [Platform Visual Walkthrough](#5-platform-visual-walkthrough)
6. [How CYBERGUARD X Works End-to-End](#6-how-cyberguard-x-works-end-to-end)
7. [Installation & Deployment Guide](#7-installation--deployment-guide)
8. [Demo Access Credentials & Security Notice](#8-demo-access-credentials--security-notice)
9. [Module-by-Module User Guide & Sample Datasets](#9-module-by-module-user-guide--sample-datasets)
10. [Database Design & Migrations](#10-database-design--migrations)
11. [REST API Reference](#11-rest-api-reference)
12. [Testing & Quality Assurance](#12-testing--quality-assurance)
13. [Safety Guardrails, Scope & Limitations](#13-safety-guardrails-scope--limitations)
14. [Source Control & GitHub Publishing Guide](#14-source-control--github-publishing-guide)
15. [Troubleshooting](#15-troubleshooting)

---

## 1. Executive Summary & Business Purpose

Modern security teams routinely struggle with fragmented visibility: asset registers live in spreadsheets, vulnerability reports from Nmap or Greenbone/OpenVAS sit in disconnected exports, SIEM/EDR detection rules are rarely validated in a repeatable way, and remediation follow-ups lack clear ownership or audit trails.

**CYBERGUARD X** unifies defensive posture management and safe, authorised security validation inside a single Security Operations Center (SOC) web platform:

- **Centralized Asset & Vulnerability Management:** Tracks IT assets, imports CSV/JSON/OpenVAS XML/Nmap XML scan outputs, and calculates severity strictly from CVSS v3 scores without fabricating missing scores.
- **Safe Authorised Security Validation:** Runs harmless, non-destructive synthetic security simulation scenarios strictly on explicitly authorised private/lab assets and correlates imported telemetry to measure detection coverage and delay.
- **Transparent Risk Prioritization:** Combines CVSS severity, asset business criticality, and remediation status into a configurable **CyberGuard Risk Priority Score (0–100)**.
- **Accountability & Executive Reporting:** Tracks remediation SLAs, records every sensitive operation in an immutable audit log, and generates live **PDF** and **CSV** reports across six templates.

---

## 2. Operational Impact (Before vs. After Adoption)

| Capability | Before CYBERGUARD X | After CYBERGUARD X |
| :--- | :--- | :--- |
| **Asset Inventory** | Static spreadsheets with inconsistent ownership and criticality metadata | Searchable, filterable asset repository with IP/hostname validation and authorised-lab tagging |
| **Vulnerability Triage** | Disconnected scanner exports; unrated items confused with `0.0` | Unified CSV, JSON, and OpenVAS XML ingestion; missing CVSS preserved distinctly as `Unrated (N/A)` |
| **Detection Testing** | Unverified assumptions about SIEM/EDR alert coverage | Measurable detection rate (`%`), matched vs. missed scenarios, and average detection delay (seconds) |
| **Risk Prioritization** | Flat CVE lists lacking business asset context | Asset-level **CyberGuard Risk Priority Score (0–100)** ranking highest-exposure critical assets first |
| **Remediation Tracking** | Ad-hoc tracking with missed deadlines | Assigned owners, due dates, overdue alerts, remediation notes, and vulnerability status synchronization |
| **Audit & Reporting** | Manual compilation of compliance evidence and executive slides | Searchable audit logs and 1-click PDF/CSV report generation from live database records |

---

## 3. Stakeholders, User Roles & Access Matrix

CYBERGUARD X enforces Role-Based Access Control (RBAC) across both the API middleware and user interface:

| Role | Target Persona | Permissions |
| :--- | :--- | :--- |
| **Admin** | SOC Lead, Platform Administrator | Full CRUD on assets, vulnerabilities, scans, simulations, detections, remediation, and reports; modify platform settings and risk weights; create user accounts; view audit logs. |
| **Security Analyst** | Blue Team / Purple Team Analyst, Vulnerability Engineer | Full operational access: manage assets, import scans/vulnerabilities, execute safe lab simulations, import telemetry for detection validation, manage remediation tasks, generate reports. |
| **Viewer** | CISO, Management, Compliance Auditor | Read-only access to dashboards, inventories, risk analytics, validation metrics, audit logs, and downloading generated PDF/CSV reports. |

---

## 4. System Architecture & Technology Stack

### Architecture Diagram

```text
+-----------------------------------+        HTTP /api/*         +----------------------------------------+
|  React + Vite + TypeScript UI     |  ----------------------->  |  Golang + Gin REST API (:8080)         |
|  - Dark Navy & Cyan SOC Theme     |   (Vite Proxy / Nginx)     |  - JWT Auth & RBAC Middleware          |
|  - Recharts & Lucide Icons        |                            |  - Simulation Safety Guardrails        |
|  - Axios Auth Interceptor         |                            |  - CSV / JSON / OpenVAS / Nmap Parsers |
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

### Technology Stack

- **Frontend:** React 18, Vite 5, TypeScript 5, Tailwind CSS 3, Recharts, Lucide React, Axios, React Router v6
- **Backend:** Go 1.26, Gin Web Framework, GORM ORM, Pure-Go SQLite (`github.com/glebarez/sqlite`), `golang-jwt/jwt/v5`, `golang.org/x/crypto/bcrypt`, `github.com/go-pdf/fpdf`
- **Security Integrations:** Nmap (private-network discovery & `-oX` XML import), Greenbone/OpenVAS XML import, CSV & JSON vulnerability/event importers
- **Deployment:** Docker & Docker Compose (multi-stage Alpine builds; Nginx reverse-proxy for frontend; Nmap bundled in backend image)

---

## 5. Platform Visual Walkthrough

| Live Security Operations Dashboard | Asset Management & Nmap Discovery |
| :---: | :---: |
| ![Dashboard](screenshots/dashboard.png) | ![Assets](screenshots/assets.png) |

| Vulnerability Assessment | Authorised Security Simulations |
| :---: | :---: |
| ![Vulnerabilities](screenshots/vulnerabilities.png) | ![Simulations](screenshots/simulations.png) |

| Detection Validation | Risk Analytics |
| :---: | :---: |
| ![Detections](screenshots/detections.png) | ![Analytics](screenshots/analytics.png) |

| Remediation Management | PDF & CSV Reports |
| :---: | :---: |
| ![Remediation](screenshots/remediation.png) | ![Reports](screenshots/reports.png) |

| Audit Logs | Platform Settings & Diagnostics |
| :---: | :---: |
| ![Audit Logs](screenshots/audit_logs.png) | ![Settings](screenshots/settings.png) |

---

## 6. How CYBERGUARD X Works End-to-End

1. **Authentication & Session Control:** Users authenticate at `/login`. Passwords are verified against `bcrypt` hashes stored in SQLite, and a signed HS256 JWT is issued. All protected routes require a valid Bearer token, and every login/logout event is recorded in `audit_logs`.
2. **Automatic Database Migration & Seeding:** On startup, the backend enables SQLite foreign keys, runs GORM `AutoMigrate` across all 11 tables, and seeds initial demo data if the `users` table is empty.
3. **Asset & Vulnerability Ingestion:** Assets can be created via UI/API or discovered via private-range Nmap / Nmap `-oX` XML import. Vulnerabilities can be added manually or imported from CSV, JSON, or Greenbone/OpenVAS XML. CVSS scores (`0.0–10.0`) automatically map to severity (`Critical: 9.0–10.0`, `High: 7.0–8.9`, `Medium: 4.0–6.9`, `Low: 0.1–3.9`, `None: 0.0`). Missing scores remain `null` (`Unrated`).
4. **Safe Simulation & Detection Correlation Loop:**
   - An Admin or Security Analyst selects an asset flagged `is_authorised_lab = true` (non-public IP only) and confirms authorisation.
   - The simulation engine generates a unique `Test ID` (e.g., `SIM-2026-A1B2C3D4`), creates a harmless synthetic `SecurityEvent`, and logs a `DetectionResult` marked `Missed`.
   - When SIEM/EDR sample events (CSV or JSON) containing matching `test_id` values are uploaded under **Detection Validation**, CYBERGUARD X marks the scenario `Detected`, computes `detection_delay_seconds`, and updates the overall detection success rate.
5. **Transparent Risk Scoring Formula:**
   - The **CyberGuard Risk Priority Score (0–100)** is a project-specific prioritization metric (distinct from official CVSS) calculated per asset using configurable weights (default: **50% CVSS Severity Exposure**, **30% Asset Business Criticality**, **20% Unresolved Remediation Exposure**).
   - Resolved vulnerabilities contribute `0` active exposure, immediately lowering the asset's score when remediated.
6. **PDF & CSV Reporting:** All 6 report templates compile live database counts, severity breakdowns, findings tables, and recommended actions into downloadable PDF or CSV documents.

---

## 7. Installation & Deployment Guide

### Option A: Docker Compose Deployment (Recommended)

Docker Compose builds both services, bundles `nmap` inside the backend container, and persists SQLite data and generated reports in named volumes (`cgx_data`, `cgx_uploads`).

**Prerequisites:** Docker Engine / Docker Desktop and Docker Compose v2+.

```bash
cd cyberguard-x
docker compose up --build -d
```

- **Web Application URL:** `http://localhost:3000`
- **Backend Health Endpoint:** `http://localhost:8080/api/health`

**Production Security Recommendation:** Set a strong `JWT_SECRET` environment variable before starting containers:

```bash
JWT_SECRET="replace-with-strong-64-char-random-secret" docker compose up --build -d
```

**Operational Commands:**
```bash
docker compose logs -f      # Stream backend & frontend logs
docker compose down         # Stop containers (preserves SQLite data)
docker compose down -v      # Stop containers and wipe data volume to reset demo state
```

---

### Option B: Manual Local Installation

**Prerequisites:** Go `1.22+` (verified on `1.26.2`), Node.js `20+` (verified on `26.13.0`), and optionally `nmap` on `PATH`.

1. **Start the Backend Server (Terminal 1):**
   ```bash
   cd cyberguard-x/backend
   cp .env.example .env      # PowerShell: Copy-Item .env.example .env
   go mod download
   go run ./cmd/server
   ```
   Backend listens on `http://localhost:8080`.

2. **Start the Frontend Server (Terminal 2):**
   ```bash
   cd cyberguard-x/frontend
   npm install
   npm run dev
   ```
   Frontend listens on `http://localhost:5173` and proxies `/api/*` requests to `:8080`.

---

## 8. Demo Access Credentials & Security Notice

> **SECURITY NOTICE:** The pre-seeded accounts below are for **local evaluation and demonstration only**. The `admin` account is flagged `must_change_password = true`, prompting a password update inside **Settings** prior to any shared deployment.

| Role | Username | Password |
| :--- | :--- | :--- |
| **Admin** | `admin` | `CyberGuard@2026!` |
| **Security Analyst** | `analyst` | `Analyst@2026!` |
| **Viewer** | `viewer` | `Viewer@2026!` |

---

## 9. Module-by-Module User Guide & Sample Datasets

Sample files for testing are located in `sample-data/`:

| Sample File | Target Module | Purpose |
| :--- | :--- | :--- |
| `sample-data/sample-nmap-scan.xml` | Asset Management | Imports discovered host & open-port metadata from Nmap `-oX` XML |
| `sample-data/sample-vulnerabilities.csv` | Vulnerability Assessment | Imports CSV findings (including an unrated item without CVSS) |
| `sample-data/sample-vulnerabilities.json` | Vulnerability Assessment | Imports structured JSON vulnerability findings |
| `sample-data/sample-openvas-report.xml` | Vulnerability Assessment / Scans | Imports Greenbone/OpenVAS XML findings |
| `sample-data/sample-security-events.csv` | Detection Validation | Imports CSV SIEM events matching seeded simulation Test IDs |
| `sample-data/sample-security-events.json` | Detection Validation | Imports JSON EDR alert matching `SIM-2026-PROC-1003` |

### Quick End-to-End Client Demo Script
1. **Login** as `admin` on `/login`.
2. Review live metrics and charts on **Dashboard** (`/`).
3. Open **Asset Management** (`/assets`) and upload `sample-data/sample-nmap-scan.xml`.
4. Open **Vulnerability Assessment** (`/vulnerabilities`) and upload `sample-data/sample-openvas-report.xml`.
5. Open **Security Simulations** (`/simulations`), choose an authorised lab asset, select a scenario, check the confirmation box, and click **Execute Safe Simulation**.
6. Open **Detection Validation** (`/detections`) and upload `sample-data/sample-security-events.json` to observe `SIM-2026-PROC-1003` change from `Missed` to `Detected`.
7. Open **Risk Analytics** (`/analytics`) to inspect updated asset rankings.
8. Open **Remediation Management** (`/remediation`) to update a task's status.
9. Open **Reports** (`/reports`), generate an **Executive Security Summary** in **PDF** and **CSV**, and download both.
10. Open **Audit Logs** (`/audit-logs`) to verify every action was recorded.

---

## 10. Database Design & Migrations

- **Engine:** SQLite via pure-Go `glebarez/sqlite` driver (no CGO required) + GORM ORM.
- **Foreign Keys:** Enforced via `PRAGMA foreign_keys = ON;`.
- **Tables (11 total):**
  1. `users` — Credentials, RBAC roles, `must_change_password`, `last_login_at`.
  2. `assets` — Name, IP/hostname, type, OS, environment, owner, criticality, `is_authorised_lab`.
  3. `vulnerabilities` — Title, CVE ID, asset FK, nullable `cvss_score`, severity, detection date, status, source, scan FK.
  4. `scans` — Scan type (`Nmap`, `OpenVAS`, `CSV`, `JSON`), target, status, findings count, summary.
  5. `simulations` — Unique `test_id`, scenario type, asset FK, `authorised_confirmed`, `is_simulated`, status.
  6. `security_events` — `Simulation` and `Imported` events with `test_id`, severity, payload, timestamp.
  7. `detection_results` — Links simulations to matched imported events with `detection_delay_seconds`.
  8. `remediation_tasks` — Task title, vulnerability/asset FKs, assignee, due date, priority, status, notes.
  9. `reports` — Metadata and file paths for generated PDF and CSV reports.
  10. `audit_logs` — Immutable action trail (`user`, `action`, `resource`, `result`, `ip_address`, `created_at`).
  11. `platform_settings` — Runtime configuration (organization name, lab-only flag, Nmap binary path, risk weights).

To reset the database cleanly during testing, stop the backend, remove `backend/cyberguard.db` (or run `docker compose down -v`), and restart.

---

## 11. REST API Reference

Base URL: `http://localhost:8080/api` (Docker frontend proxy: `http://localhost:3000/api`)  
Authentication header for protected routes: `Authorization: Bearer <jwt_token>`

| Group | Method & Path | Access | Summary |
| :--- | :--- | :--- | :--- |
| **Health** | `GET /api/health` | Public | API health status |
| **Auth** | `POST /api/auth/login` | Public | Authenticate & receive JWT |
| | `POST /api/auth/logout` | Authenticated | Record logout audit entry |
| | `GET /api/auth/me` | Authenticated | Get active user profile |
| | `POST /api/auth/change-password` | Authenticated | Update password & clear demo flag |
| | `GET /api/users`, `POST /api/users` | Admin | List and create RBAC users |
| **Dashboard** | `GET /api/dashboard` | Authenticated | Live metrics, charts, top assets, recent events/scans |
| **Assets** | `GET /api/assets`, `GET /api/assets/:id` | Authenticated | Search, filter, sort, paginate, view asset risk |
| | `POST /api/assets`, `PUT /api/assets/:id`, `DELETE /api/assets/:id` | Admin / Analyst | Create, update, delete assets with IP validation |
| **Vulnerabilities** | `GET /api/vulnerabilities`, `GET /api/vulnerabilities/:id` | Authenticated | Search, filter, sort, paginate findings |
| | `POST /api/vulnerabilities`, `PUT /api/vulnerabilities/:id`, `DELETE /api/vulnerabilities/:id` | Admin / Analyst | Manage findings & CVSS severity calculation |
| | `POST /api/vulnerabilities/import` | Admin / Analyst | Upload CSV, JSON, or OpenVAS XML |
| **Scans** | `GET /api/scans` | Authenticated | List scan history & local Nmap availability |
| | `POST /api/scans/import` | Admin / Analyst | Upload Nmap/OpenVAS XML or run private Nmap scan |
| **Simulations** | `GET /api/simulations` | Authenticated | List simulations, catalog, and lab assets |
| | `POST /api/simulations`, `POST /api/simulations/:id/run` | Admin / Analyst | Create & execute safe synthetic lab simulation |
| **Detection** | `GET /api/detections`, `GET /api/detections/analytics` | Authenticated | Validation history, coverage rate & delay metrics |
| | `POST /api/detections/import` | Admin / Analyst | Upload CSV/JSON events & correlate by `test_id` |
| **Analytics** | `GET /api/analytics` | Authenticated | Asset risk rankings, formula weights & trends |
| **Remediation** | `GET /api/remediation` | Authenticated | Filterable remediation tasks & overdue summary |
| | `POST /api/remediation`, `PUT /api/remediation/:id` | Admin / Analyst | Create & update remediation workflow |
| **Reports** | `GET /api/reports`, `GET /api/reports/:id/download` | Authenticated | List & download generated PDF/CSV reports |
| | `POST /api/reports/generate` | Admin / Analyst | Generate live PDF or CSV report |
| **Audit & Settings** | `GET /api/audit-logs` | Authenticated | Search & filter immutable audit logs |
| | `GET /api/settings` | Authenticated | View settings & runtime diagnostics |
| | `PUT /api/settings` | Admin | Update organization, Nmap & risk weight settings |

---

## 12. Testing & Quality Assurance

- **Backend Automated Tests (`go test ./...`):** Covers authentication & RBAC enforcement, asset CRUD & IP validation, CVSS v3 severity bands (including `nil` vs. `0.0`), CSV/JSON/OpenVAS XML/Nmap XML/security-event parsers, simulation safety guardrails, detection matching & delay calculation, risk scoring, and PDF/CSV report generation & download.
- **Static Checks:** Verified with `gofmt -l .`, `go vet ./...`, and TypeScript production build (`tsc -b && vite build`).
- **Live End-to-End Browser Verification:** Verified all 11 views, login flow, live charts, and PDF report generation with zero console errors and zero failed HTTP requests.

---

## 13. Safety Guardrails, Scope & Limitations

1. **Controlled Simulations Only:** Simulations never execute real exploits, credential theft, persistence, ransomware, or exfiltration. They generate synthetic `[SIMULATED]` telemetry records solely for explicitly authorised non-public lab assets.
2. **Imported Event Correlation vs. Live Monitoring:** Detection Validation analyzes imported CSV/JSON event batches against simulation `Test ID`s; CYBERGUARD X does not claim continuous live endpoint or network monitoring unless connected to an external telemetry pipeline.
3. **Nmap Availability:** Live Nmap execution requires the `nmap` binary on `PATH` (pre-installed in Docker). On local hosts without `nmap`, CYBERGUARD X displays an explicit unavailable notice while keeping Nmap XML (`-oX`) import active.
4. **Custom Risk Priority Score:** The 0–100 score in Risk Analytics is a project-specific prioritization metric and is explicitly distinct from official CVSS scores.

---

## 14. Source Control & GitHub Publishing Guide

A `.gitignore` file is pre-configured to exclude `*.db`, `.env`, `node_modules/`, `dist/`, and uploaded files while preserving source code, `sample-data/`, and `docs/screenshots/`.

```bash
cd cyberguard-x
git add .
git commit -m "feat: deliver CYBERGUARD X full-stack cybersecurity MVP"
git branch -M main
git remote add origin https://github.com/<YOUR_USERNAME>/cyberguard-x.git
git push -u origin main
```

---

## 15. Troubleshooting

- **`Nmap binary is not installed` on bare-metal host:** Install Nmap from `https://nmap.org/download.html`, use **Import Nmap XML** with `sample-data/sample-nmap-scan.xml`, or deploy via `docker compose up --build`.
- **Port conflict on `8080`, `5173`, or `3000`:** Adjust `PORT` in `backend/.env` or port mappings in `docker-compose.yml`.
- **Reset demo data or password:** Delete `backend/cyberguard.db` (or run `docker compose down -v`) and restart the backend to regenerate and re-seed a clean database.
