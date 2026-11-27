# CYBERGUARD X — Complete Project Guide, Architecture & Impact Documentation

**Project Name:** CYBERGUARD X — Integrated Cyber Defence and Offensive Security Validation Suite  
**Location:** `cyberguard-x/`  
**Purpose:** A locally runnable, full-stack cybersecurity operations (SOC), vulnerability management, safe security simulation, detection validation, risk scoring, and executive reporting platform.

---

## Table of Contents

1. [Why Should We Build and Use CYBERGUARD X? (Purpose & Problem Solved)](#1-why-should-we-build-and-use-cyberguard-x)
2. [What Changes / Improvements Does It Bring? (Before vs. After Impact)](#2-what-changes--improvements-does-it-bring)
3. [Who Uses This Platform & What Tools Are Integrated?](#3-who-uses-this-platform--what-tools-are-integrated)
4. [How Does CYBERGUARD X Work Internally? (End-to-End Flow)](#4-how-does-cyberguard-x-work-internally)
5. [How to Install and Run CYBERGUARD X (Step-by-Step)](#5-how-to-install-and-run-cyberguard-x)
6. [Step-by-Step Walkthrough of Every Module](#6-step-by-step-walkthrough-of-every-module)
7. [Demo Credentials & Role Permissions](#7-demo-credentials--role-permissions)
8. [Safety Guardrails & Honest Scope](#8-safety-guardrails--honest-scope)

---

## 1. Why Should We Build and Use CYBERGUARD X?

In most organizations, labs, and student/enterprise security setups, cybersecurity data is scattered across disconnected tools:
- Asset lists live in spreadsheets.
- Vulnerability scan exports (Nmap, Greenbone/OpenVAS, CSV, JSON) sit in static folders.
- Security teams assume SIEM/EDR rules are working, without testing whether alerts actually fire.
- Remediation tasks are tracked in chat messages without SLA deadlines or audit trails.
- Management asks for a status report, forcing analysts to manually build slides and tables.

**CYBERGUARD X solves this by unifying Defence + Safe Validation in one platform:**
1. **Single Source of Truth:** Connects Assets, Vulnerabilities, Scans, Remediation Tasks, Simulations, Detection Results, and Audit Logs inside one relational SQLite database.
2. **Safe Purple-Team Validation:** Lets security teams test whether their detection pipeline catches specific scenarios (port scan, brute-force login burst, suspicious process, unusual network connection, privilege escalation) using **harmless synthetic events** strictly on authorised lab targets—zero risk of damaging production systems.
3. **Prioritization Beyond Raw CVSS:** A CVSS 7.5 vulnerability on a non-critical test workstation is not as urgent as a CVSS 8.8 flaw on a `Critical` production core database. CYBERGUARD X combines CVSS + Asset Business Criticality + Remediation Status into a transparent **CyberGuard Risk Priority Score (0–100)**.
4. **Auditability & Executive Reporting:** Every sensitive action is logged in an immutable audit trail, and stakeholders can export live **PDF** and **CSV** reports in one click.

---

## 2. What Changes / Improvements Does It Bring?

| Area | Before CYBERGUARD X | After CYBERGUARD X |
| :--- | :--- | :--- |
| **Asset Visibility** | Scattered spreadsheets, unknown ownership or criticality | Centralized searchable inventory with IP/hostname validation, business criticality, and lab-authorisation flags |
| **Vulnerability Tracking** | Static scan dumps; missing CVSS scores often guessed or confused with `0.0` | Unified CSV/JSON/OpenVAS XML import; automatic CVSS v3 severity mapping; missing scores clearly marked `Unrated (N/A)` |
| **Security Testing** | Risky ad-hoc scripts or untested detection assumptions | Guardrail-enforced synthetic simulations locked to private lab assets with mandatory human confirmation |
| **Detection Confidence** | "We think our SIEM detects attacks" (unverified) | Measurable **Detection Rate (%)**, **Detected vs. Missed** breakdown, and **Average Detection Delay (seconds)** |
| **Risk Prioritization** | Flat list of CVEs without business context | Weighted **CyberGuard Risk Priority Score (0–100)** ranking the riskiest assets first |
| **Remediation** | Lost follow-ups and missed deadlines | Assigned owners, due dates, overdue alerts, notes, and automatic vulnerability status sync |
| **Reporting & Compliance** | Hours spent building manual Word/Excel summaries | Instant 1-click PDF & CSV exports across 6 report templates + searchable Audit Logs |

---

## 3. Who Uses This Platform & What Tools Are Integrated?

### A. User Roles & Teams Who Use CYBERGUARD X

1. **SOC Lead / Administrator (`Admin` role)**
   - Manages users & RBAC permissions, configures risk weights and platform settings, oversees overall risk posture, and audits platform activity.
2. **Blue Team / Purple Team / Security Analyst (`Security Analyst` role)**
   - Inventories assets, imports Nmap/OpenVAS/CSV/JSON scan results, runs safe lab simulations, imports SIEM/EDR telemetry to validate detection coverage, manages remediation tasks, and generates reports.
3. **CISO / Management / Auditors (`Viewer` role)**
   - Reviews dashboards, risk trends, remediation SLAs, compliance audit logs, and downloads executive PDF/CSV reports without risk of modifying operational data.
4. **Cybersecurity Students / Lab Engineers**
   - Uses CYBERGUARD X as a controlled cyber-range workbench to learn vulnerability management, CVSS scoring, SIEM log correlation, and SOC reporting.

### B. Tools & Technologies Used Inside CYBERGUARD X

| Layer | Tools / Libraries Used | Why Chosen |
| :--- | :--- | :--- |
| **Frontend UI** | React 18, Vite 5, TypeScript, Tailwind CSS 3 | Fast, responsive, type-safe dark SOC dashboard interface |
| **Charts & Icons** | Recharts, Lucide React | Interactive Donut, Area, Bar, and Line charts with clean security iconography |
| **HTTP Client** | Axios + React Router v6 | Automatic JWT attachment, 401 redirect protection, protected routes |
| **Backend API** | Golang (Go 1.26) + Gin Web Framework | High-performance, strongly typed REST API with centralized middleware |
| **Database & ORM** | SQLite + GORM (`glebarez/sqlite` pure-Go driver) | Zero-CGO, zero-setup persistent relational database on Windows, Linux, and Docker |
| **Auth & Security** | `golang-jwt/jwt/v5` + `bcrypt` | Stateless JWT authentication + industry-standard salted password hashing |
| **Scanner Integrations** | **Nmap** (private-network discovery & `-oX` XML import), **Greenbone/OpenVAS** XML importer, **CSV/JSON** parsers | Works with real industry scanner formats without forcing external vendor lock-in |
| **Reporting** | `go-pdf/fpdf` + Go `encoding/csv` | Generates structured, live database-backed PDF and CSV reports |
| **Containers** | Docker, Docker Compose, Nginx | One-command reproducible deployment with `nmap` pre-installed in the backend image |

---

## 4. How Does CYBERGUARD X Work Internally?

### End-to-End Request & Data Flow

1. **Authentication (`POST /api/auth/login`)**
   - User submits username & password on `/login`.
   - Backend verifies the password against the `bcrypt` hash in SQLite `users`, logs the attempt in `audit_logs`, and returns a signed JWT containing `user_id`, `username`, and `role`.
   - Frontend stores the token and attaches `Authorization: Bearer <token>` on every API call via Axios interceptors.

2. **Database Initialization & Seeding (`backend/cmd/server/main.go`)**
   - On startup, `migrations.Run(db)` enables SQLite foreign keys and creates/migrates all **11 tables**:
     `users`, `assets`, `vulnerabilities`, `scans`, `simulations`, `security_events`, `detection_results`, `remediation_tasks`, `reports`, `audit_logs`, `platform_settings`.
   - `migrations.Seed(db)` populates realistic demo records automatically on first run if `users` is empty.

3. **Asset & Vulnerability Pipeline**
   - Analysts add assets manually, import an Nmap `-oX` XML file, or run private-range Nmap discovery (when `nmap` is installed).
   - Vulnerabilities are added manually or imported from **CSV**, **JSON**, or **Greenbone/OpenVAS XML** (`POST /api/vulnerabilities/import`).
   - If a CVSS score (`0.0–10.0`) is provided, severity is calculated strictly from CVSS v3 bands (`9.0–10.0` Critical, `7.0–8.9` High, `4.0–6.9` Medium, `0.1–3.9` Low, `0.0` None). Missing CVSS scores remain `null` (`Unrated`)—never fabricated.

4. **Safe Simulation -> Detection Validation Loop**
   - **Step A (Simulation):** An Admin or Analyst selects an asset marked `is_authorised_lab = true` with a private/lab IP, chooses one of the 5 safe scenarios, and checks the authorisation confirmation box.
   - **Step B (Guardrail Check):** `simulations.ValidateSafetyGuardrails` verifies the asset is an authorised lab target and **rejects** any public IP or external domain.
   - **Step C (Synthetic Event):** The backend generates a unique `Test ID` (e.g., `SIM-2026-A1B2C3D4`), saves a synthetic `SecurityEvent` (`[SIMULATED]`), and creates a `DetectionResult` row initialized as `Missed`.
   - **Step D (Detection Validation):** The analyst uploads a SIEM/EDR telemetry export (`CSV` or `JSON`) via `/detections`. The backend parses `test_id` values, matches them to simulations, flips status to `Detected`, and calculates `detection_delay_seconds = event.timestamp - simulation.executed_at`.

5. **Dynamic Risk Scoring (`services/risk.go`)**
   - Each asset's **CyberGuard Risk Priority Score (0–100)** combines:
     - **CVSS / Severity Exposure (50% default)** — weighted by open vs. resolved status (`Open: 1.0`, `In Progress: 0.65`, `Accepted Risk: 0.20`, `Resolved: 0.0`).
     - **Asset Business Criticality (30% default)** — `Critical: 100`, `High: 78`, `Medium: 52`, `Low: 25`.
     - **Unresolved Remediation Pressure (20% default)** — scales with the number of active unresolved findings.
   - All weights are configurable by an `Admin` under **Settings**.

6. **PDF/CSV Reporting & Audit Trail**
   - Every create/update/delete/import/simulation/login/logout/report action calls `services.RecordAudit(...)` to write an entry to `audit_logs`.
   - `/reports` compiles live SQLite queries into a formatted PDF or CSV saved under `backend/uploads/reports/` and streams it for download.

---

## 5. How to Install and Run CYBERGUARD X

### Method 1: Run Using Docker Compose (Easiest & Complete)

> **Why Docker?** Docker Compose automatically builds both Frontend & Backend, bundles **Nmap** inside the backend container, and persists your SQLite database across restarts.

1. Make sure **Docker Desktop** (or Docker Engine + Compose v2) is running.
2. Open a terminal inside the project folder:
   ```powershell
   cd "D:\PSGR\SIVA B R\cyberguard-x"
   docker compose up --build -d
   ```
3. Wait for build & startup (first build takes ~1–2 minutes), then open:
   - **Frontend UI:** `http://localhost:3000`
   - **Backend Health API:** `http://localhost:8080/api/health`
4. To view logs or stop:
   ```powershell
   docker compose logs -f
   docker compose down        # Keeps database volume
   docker compose down -v     # Resets database to fresh demo data
   ```

---

### Method 2: Run Locally Without Docker (Go + Node.js)

**Prerequisites:** Go `1.22+` (verified on `1.26.2`) and Node.js `20+` (verified on `26.13.0`).

1. **Start the Golang Backend (Terminal 1):**
   ```powershell
   cd "D:\PSGR\SIVA B R\cyberguard-x\backend"
   Copy-Item .env.example .env -ErrorAction SilentlyContinue
   go mod download
   go run ./cmd/server
   ```
   You should see: `CYBERGUARD X backend listening on http://localhost:8080`

2. **Start the React Frontend (Terminal 2):**
   ```powershell
   cd "D:\PSGR\SIVA B R\cyberguard-x\frontend"
   npm install
   npm run dev
   ```
   You should see Vite running at `http://localhost:5173`.

3. Open **`http://localhost:5173`** in Chrome or Edge.

---

## 6. Step-by-Step Walkthrough of Every Module

1. **Login (`/login`):** Click one of the quick-fill demo buttons (**Admin**, **Analyst**, or **Viewer**) or type credentials manually and click **Sign In to SOC Console**.
2. **Dashboard (`/`):** View live database KPIs, Vulnerability Severity Donut Chart, Risk Trend Area Chart, Remediation Bar Chart, Top 5 Vulnerable Assets, Recent Security Events, and Recent Scans.
3. **Asset Management (`/assets`):**
   - Click **Add Asset** to register a server, database, web app, workstation, network device, or cloud asset.
   - Check **Mark as explicitly authorised Lab asset** only for private/isolated lab targets.
   - Click **Import Nmap XML** and upload `sample-data/sample-nmap-scan.xml` to test automated host discovery import.
4. **Vulnerability Assessment (`/vulnerabilities`):**
   - Click **Add Vulnerability** to test automatic CVSS-to-severity calculation (try entering `9.5` -> Critical, `0` -> None, or leaving CVSS blank -> Unrated).
   - Click **Import CSV / JSON / OpenVAS XML** and test with `sample-data/sample-vulnerabilities.csv`, `sample-vulnerabilities.json`, or `sample-openvas-report.xml`.
5. **Security Simulations (`/simulations`):**
   - Select an authorised lab asset (e.g., `lab-auth-gateway-01`), pick a scenario, check the confirmation box, and click **Execute Safe Simulation**.
   - Copy the generated `Test ID` (e.g., `SIM-2026-...`).
6. **Detection Validation (`/detections`):**
   - Notice seeded `SIM-2026-PROC-1003` starts as `Missed`.
   - Click **Import Security Events (CSV / JSON)** and upload `sample-data/sample-security-events.json`.
   - Watch `SIM-2026-PROC-1003` flip to `Detected` and the Detection Rate jump from `66.7%` to `100%`!
7. **Risk Analytics (`/analytics`):** Inspect the documented scoring formula, total vs. unresolved vulnerability chart, and ranked asset risk table.
8. **Remediation Management (`/remediation`):** Filter by `Show Overdue Tasks Only`, create a new task, or edit an existing task's status (`Open` -> `In Progress` -> `Resolved`).
9. **Reports (`/reports`):** Select any of the 6 report templates, pick **PDF** or **CSV**, click **Generate Report**, and click **Download**.
10. **Audit Logs (`/audit-logs`) & Settings (`/settings`):** Search all recorded actions in Audit Logs; change the demo admin password or tune risk scoring weights in Settings.

---

## 7. Demo Credentials & Role Permissions

| Username | Password | Role | What They Can Do |
| :--- | :--- | :--- | :--- |
| `admin` | `CyberGuard@2026!` | **Admin** | Everything + Settings configuration + User creation |
| `analyst` | `Analyst@2026!` | **Security Analyst** | Asset/Vuln CRUD, Scans, Simulations, Detections, Remediation, Reports |
| `viewer` | `Viewer@2026!` | **Viewer** | Read-only access across dashboards, tables, analytics, audit logs, and report downloads |

> **Note:** On first login as `admin`, an amber banner reminds you to change the demo password in **Settings**.

---

## 8. Safety Guardrails & Honest Scope

- **No Real Exploits:** Simulations strictly generate harmless synthetic telemetry records (`[SIMULATED]`) and never run payloads, credential dumping, persistence, or network attacks.
- **Public IP Protection:** Both asset lab-flagging and simulation execution reject public IPv4/IPv6 addresses and external domains.
- **Imported Telemetry Disclaimer:** Detection Validation evaluates imported CSV/JSON event batches; it does not claim continuous real-time endpoint agent monitoring unless an external SIEM integration is connected.
- **Nmap Availability:** On bare-metal Windows without Nmap installed on `PATH`, live discovery displays an honest unavailable notice and points you to Nmap XML import or Docker Compose (where Nmap is pre-installed).
