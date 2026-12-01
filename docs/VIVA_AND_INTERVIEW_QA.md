# CYBERGUARD X — Viva & Technical Interview Questions and Answers

This guide prepares you for **university project vivas, client walkthroughs, and cybersecurity/full-stack engineering interviews** based directly on the **CYBERGUARD X** codebase.

---

## Part 1: Project Overview & Viva Fundamentals

### Q1. What is CYBERGUARD X, and what problem does it solve?
**Answer:**  
CYBERGUARD X is an integrated full-stack cybersecurity posture management and safe security validation platform. In real-world environments, asset inventories, vulnerability scan reports (Nmap, OpenVAS), SIEM detection testing, remediation tracking, and executive reporting are fragmented across separate tools. CYBERGUARD X unifies all of them into one SOC web platform backed by a persistent SQLite database, allowing teams to inventory assets, ingest vulnerabilities, safely validate detection pipelines using synthetic lab events, prioritize risk with business context, track remediation SLAs, and export live PDF/CSV reports.

### Q2. What are the core modules in CYBERGUARD X?
**Answer:**  
The platform provides 10 primary SOC navigation modules behind JWT authentication:
1. **Dashboard** (live database KPIs, charts, top 5 vulnerable assets, recent events & scans)
2. **Asset Management** (CRUD, validation, search/filter/pagination, Nmap discovery & XML import)
3. **Vulnerability Assessment** (manual entry, CSV/JSON/Greenbone OpenVAS XML import, CVSS severity mapping)
4. **Security Simulations** (safe, lab-only synthetic telemetry exercises with unique Test IDs)
5. **Detection Validation** (CSV/JSON event import, `test_id` correlation, detection rate & delay calculation)
6. **Risk Analytics** (transparent CyberGuard Risk Priority Score 0–100 & asset risk ranking)
7. **Remediation Management** (task assignment, due dates, overdue tracking, status sync)
8. **Reports** (PDF & CSV generation across 6 report templates)
9. **Audit Logs** (searchable immutable trail of security-sensitive actions)
10. **Settings** (password security, scanner diagnostics, configurable risk weights, RBAC user management)

### Q3. Why did you choose Go (Golang) for the backend and React + TypeScript for the frontend?
**Answer:**  
- **Golang with Gin & GORM** provides strong static typing, fast compilation, built-in concurrency primitives, memory safety, and low container footprint—ideal for security APIs, XML/CSV parsing, and PDF generation.
- **React 18 with TypeScript, Tailwind CSS, and Recharts** enables a responsive, type-safe SOC-style interface with interactive data visualizations and clean separation between API services, auth state, and UI pages.

### Q4. Why SQLite instead of PostgreSQL or MySQL? Can it scale?
**Answer:**  
SQLite (`glebarez/sqlite`, a pure-Go driver) was chosen for a zero-configuration, single-file persistent MVP that runs identically on Windows, Linux, and Alpine Docker containers without CGO or external database servers. Because all queries go through **GORM ORM**, migrating to PostgreSQL for multi-node enterprise scale only requires swapping the GORM dialect driver in `cmd/server/main.go`.

---

## Part 2: Cybersecurity Architecture & Domain Questions

### Q5. How do you ensure your Security Simulation module is safe and cannot be misused to attack external targets?
**Answer:**  
CYBERGUARD X enforces four strict backend guardrails in `internal/simulations/engine.go` and `internal/services/validation.go`:
1. **Zero Real Exploits:** Simulations never execute OS shell commands, malware, credential theft, ransomware, or network attacks—they generate strictly harmless synthetic telemetry records marked `[SIMULATED]`.
2. **Authorised Lab Flag Required:** The target asset must have `is_authorised_lab = true` in the database. Production assets (`is_authorised_lab = false`) are rejected with HTTP `403 Forbidden`.
3. **Public IP / External Domain Block:** `IsPublicIPOrExternalTarget` parses IPs and CIDRs and blocks any routable public IP or external domain, permitting only private RFC1918, loopback, link-local, or `.local`/`.lab` targets.
4. **Explicit Confirmation & RBAC:** Only an `Admin` or `Security Analyst` can run simulations, and they must pass `authorised_confirmed: true`. Every allowed and blocked attempt is recorded in `audit_logs`.

### Q6. How does Detection Validation work, and why do you distinguish imported events from live monitoring?
**Answer:**  
Each simulation generates a unique correlation ID (`TestID`, e.g., `SIM-2026-A1B2C3D4`) and initializes a `DetectionResult` record as `Missed`. When an analyst imports SIEM or EDR log exports (CSV or JSON) via `/api/detections/import`, the backend matches incoming `test_id` values against simulations, flips the status to `Detected`, and calculates `detection_delay_seconds` from the timestamp difference.  
We explicitly state that this validates **imported sample/SIEM telemetry batches** rather than claiming continuous real-time endpoint monitoring, because no host agent is installed on target machines—honesty about monitoring scope is critical in cybersecurity engineering.

### Q7. How do you calculate vulnerability severity, and how do you handle missing CVSS scores?
**Answer:**  
In `services.SeverityFromCVSS`:
- `9.0 – 10.0` → `Critical`
- `7.0 – 8.9` → `High`
- `4.0 – 6.9` → `Medium`
- `0.1 – 3.9` → `Low`
- `0.0` → `None`  
Crucially, `CVSSScore` is a nullable `*float64` pointer in Go and SQLite. If a finding has no CVSS score (e.g., a manual configuration audit), it stays `nil` (`Unrated (N/A)`) rather than defaulting to `0.0`. We never invent CVSS scores.

### Q8. Explain your Risk Priority Score formula. Is it the same as CVSS?
**Answer:**  
No—we explicitly document that the **CyberGuard Risk Priority Score (0–100)** is a project-specific prioritization metric, **not** an official CVSS score. CVSS measures technical vulnerability severity alone, whereas our score evaluates **asset-level business risk** using three configurable weights (default `50% / 30% / 20%`):
1. **CVSS / Severity Exposure (50%):** Combines peak and density-adjusted active vulnerability severity, multiplied by remediation status (`Open: 1.0`, `In Progress: 0.65`, `Accepted Risk: 0.20`, `Resolved: 0.0`).
2. **Asset Business Criticality (30%):** Maps `Critical` (100), `High` (78), `Medium` (52), and `Low` (25).
3. **Unresolved Remediation Pressure (20%):** Scales with the count of active unresolved findings.  
When all vulnerabilities on an asset are marked `Resolved`, its Risk Priority Score drops to `0`.

### Q9. How do you protect against XML External Entity (XXE) vulnerabilities when importing OpenVAS or Nmap XML reports?
**Answer:**  
Go's standard library `encoding/xml` decoder does not resolve or expand external DTD entities by default, neutralizing classic XXE file-disclosure and SSRF vectors. In addition, the backend enforces `http.MaxBytesReader` upload size limits (`MAX_UPLOAD_MB`, default 10 MB) and validates extensions and schema fields before persisting records.

### Q10. What happens if Nmap is not installed on the machine running the backend?
**Answer:**  
Before executing live discovery, `/api/scans` and `/api/scans/import` check `exec.LookPath(nmapBin)`. If `nmap` is missing (such as on a clean Windows host without Nmap installed), the API does **not** crash or fake scan results—it records a `Scan` with `Status: "Unavailable"`, returns HTTP `503` with clear setup instructions, and allows the user to upload an Nmap `-oX` XML report instead. In Docker Compose, the backend `Dockerfile` installs `nmap` via `apk add nmap` so live private-network discovery works out of the box.

---

## Part 3: Backend, Authentication & Database Questions

### Q11. How is authentication and authorization implemented?
**Answer:**  
- **Password Storage:** Passwords are hashed using `bcrypt` (`golang.org/x/crypto/bcrypt` with `DefaultCost`)—never stored in plaintext.
- **Session Tokens:** `/api/auth/login` verifies credentials and issues an `HS256`-signed JWT (`golang-jwt/jwt/v5`) with expiry (`JWT_EXPIRY_HOURS`).
- **Middleware:** `middleware.AuthRequired` validates the `Authorization: Bearer <token>` header on all `/api/*` routes (except `/api/health` and `/api/auth/login`). `middleware.RequireRoles` enforces RBAC so `Viewer` users receive `403 Forbidden` on write/create/delete endpoints, and only `Admin` users can modify platform settings or create users.

### Q12. Why did you enable `PRAGMA foreign_keys = ON` in SQLite?
**Answer:**  
By default, SQLite parses foreign key constraints in `CREATE TABLE` statements but does **not** enforce them unless `PRAGMA foreign_keys = ON` is executed on the connection. Enabling it in `migrations/migrate.go` ensures referential integrity (e.g., preventing orphaned vulnerability references and ensuring `ON DELETE CASCADE` / `ON DELETE SET NULL` behaviors work properly).

### Q13. How does your Audit Logging system work?
**Answer:**  
`services.RecordAudit` captures `user_id`, `username`, `action` (e.g., `LOGIN`, `ASSET_CREATE`, `VULN_IMPORT`, `SIMULATION_RUN`, `SIMULATION_BLOCKED`, `REMEDIATION_UPDATE`, `REPORT_GENERATE`), `resource`, `resource_id`, `details`, `result` (`Success`, `Failure`, `Denied`), `ip_address`, and timestamp. These logs are read-only via `GET /api/audit-logs` with search, outcome filtering, and pagination.

### Q14. How are PDF and CSV reports generated?
**Answer:**  
In `internal/reports/generator.go`, `BuildReportData` queries live SQLite tables for the selected report template (6 supported types), builds executive summaries, key metrics, severity counts, findings rows, and recommended actions, and writes either a formatted PDF (`github.com/go-pdf/fpdf`) or UTF-8 CSV (`encoding/csv`) to disk inside `uploads/reports/`. The frontend downloads the file via Axios with `responseType: 'blob'` so the JWT stays in the `Authorization` header instead of leaking in URL query strings.

---

## Part 4: Frontend, DevOps & Testing Questions

### Q15. How do protected routes work in the React frontend?
**Answer:**  
`AuthProvider` (`src/hooks/useAuth.tsx`) checks `localStorage` for `cgx_token` and calls `GET /api/auth/me` on startup to verify the token is still valid. In `App.tsx`, `ProtectedRoute` redirects unauthenticated users to `/login`. Additionally, an Axios response interceptor in `src/services/api.ts` catches `401 Unauthorized` responses, clears local tokens, and redirects to `/login`.

### Q16. How does the React frontend communicate with the Go backend in both local dev and Docker?
**Answer:**  
- In **local development**, Vite's `vite.config.ts` proxies `/api/*` requests from `http://localhost:5173` to `http://localhost:8080`.
- In **Docker Compose**, `frontend/Dockerfile` builds the static React bundle and serves it via **Nginx** on port `3000 -> 80`, where `frontend/nginx.conf` proxies `/api/*` internally over Docker's bridge network to `http://backend:8080/api/`. This avoids CORS complexity in production.

### Q17. What automated tests did you write and run?
**Answer:**  
Backend unit and HTTP integration tests using Go's `testing` and `httptest` packages against isolated temporary SQLite databases cover:
- `services_test.go`: CVSS v3 severity boundaries (including `0.0` vs `nil`), IP/hostname validation, public IP blocklists, and asset risk score calculation (open vs resolved).
- `parsers_test.go`: CSV, JSON, OpenVAS XML, Nmap XML, and security-event CSV/JSON parsing.
- `api_test.go`: Login, 401 unauthorized checks, Viewer 403 RBAC enforcement, Asset CRUD & validation, blocking non-lab simulations, executing safe lab simulations, importing matching detection events, CSV vulnerability upload, and generating & downloading non-empty PDF and CSV reports.

---

## Part 5: Rapid-Fire Tricky / Scenario Interview Questions

### Q18. What happens if someone tries to mark `8.8.8.8` as an Authorised Lab Asset?
**Answer:**  
`validateAssetInput` in `assets_handler.go` calls `services.IsPublicIPOrExternalTarget("8.8.8.8")`, which detects it is a routable public IP and immediately rejects the request with `400 Bad Request`.

### Q19. What happens if an Analyst tries to run a simulation on a Production database asset?
**Answer:**  
Even if `authorised_confirmed` is set to `true`, `simulations.ValidateSafetyGuardrails` checks `asset.IsAuthorisedLab`. Because production assets have `is_authorised_lab = false`, execution is blocked with `403 Forbidden`, and a `SIMULATION_RUN_BLOCKED` (`Denied`) entry is written to `audit_logs`.

### Q20. What security improvements would you add before deploying CYBERGUARD X to an enterprise production environment?
**Answer:**  
1. Terminate TLS/HTTPS in front of Nginx (e.g., Let's Encrypt or corporate reverse proxy).
2. Store `JWT_SECRET` in a secrets manager and add short-lived access tokens + refresh token rotation/revocation.
3. Migrate SQLite to PostgreSQL for concurrent multi-replica backend scaling.
4. Connect a real SIEM webhook/syslog ingestion worker instead of manual CSV/JSON batch uploads.
5. Add rate limiting on `/api/auth/login` and optional MFA (TOTP) for `Admin` accounts.
