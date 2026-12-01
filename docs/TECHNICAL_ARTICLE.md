# Building CYBERGUARD X: Bridging Vulnerability Management and Safe Security Validation in One Full-Stack SOC Platform

**Subtitle:** *How we designed an integrated cybersecurity posture, safe purple-team simulation, detection validation, and risk analytics suite using Golang, SQLite, React, TypeScript, and Docker.*

---

## Abstract

Most small-to-mid-sized security teams and academic cybersecurity labs struggle with fragmented tooling. Asset inventories reside in spreadsheets, Nmap and Greenbone/OpenVAS scan exports remain static files, SIEM/EDR detection rules are rarely validated systematically, and remediation tracking lacks measurable prioritization. **CYBERGUARD X** addresses this gap by combining **defensive posture management** (asset inventory, vulnerability ingestion, remediation workflows, audit logging, and executive reporting) with **controlled, non-destructive security validation** (safe lab-only synthetic simulations and telemetry correlation) inside a single locally runnable web platform.

---

## 1. The Core Problem: Disconnected Visibility and Unverified Defences

When evaluating an organization's security readiness, three recurring gaps appear:

1. **Fragmented Vulnerability Context:** A raw CVSS score tells you how severe a flaw is in isolation, not how dangerous it is to *your* business. A medium-severity flaw on a critical customer database often deserves higher attention than a high-severity flaw on an isolated test machine.
2. **Untested Detection Pipelines:** Teams deploy SIEM or EDR alerting rules and assume they work—until an incident occurs. Running real exploits or offensive tools against production infrastructure to test alerts is unacceptable.
3. **Missing Score Fabrication & Ambiguity:** Many tools convert missing CVSS scores to `0.0`, blurring the critical distinction between *"verified zero impact"* and *"not yet scored."*

**CYBERGUARD X** was architected from the ground up to solve these exact engineering and operational challenges.

---

## 2. System Architecture

CYBERGUARD X follows a clean, decoupled client-server architecture packaged for both bare-metal local execution and containerized deployment via Docker Compose:

```text
+-----------------------------------+        HTTP /api/*         +----------------------------------------+
|  React 18 + Vite + TypeScript UI  |  ----------------------->  |  Golang + Gin REST API (:8080)         |
|  - Dark Navy & Cyan SOC Theme     |   (Vite Proxy / Nginx)     |  - JWT (HS256) & RBAC Middleware       |
|  - Recharts Analytics             |                            |  - Lab-Only Simulation Guardrails      |
|  - Axios Auth Interceptor         |                            |  - CSV / JSON / OpenVAS / Nmap Parsers |
+-----------------------------------+                            |  - PDF (go-pdf/fpdf) & CSV Generator   |
                                                                 +-------------------+--------------------+
                                                                                     |
                                                                                     v
                                                                 +----------------------------------------+
                                                                 |  SQLite Database via GORM              |
                                                                 |  - 11 Relational Tables + Foreign Keys |
                                                                 |  - Pure-Go Driver (glebarez/sqlite)    |
                                                                 +----------------------------------------+
```

### Key Architectural Choices

- **Golang + Gin + Pure-Go SQLite (`glebarez/sqlite`):** Using a pure-Go SQLite driver eliminates CGO compiler dependencies across Windows development machines and Linux Alpine Docker containers while preserving full relational foreign-key enforcement (`PRAGMA foreign_keys = ON;`).
- **Role-Based Access Control (RBAC):** Three clear operational roles—`Admin`, `Security Analyst`, and `Viewer`—enforced at both the Gin middleware layer and the React UI layer, backed by `bcrypt` password hashing and `HS256` JWTs.

---

## 3. Engineering Highlights & Security Guardrails

### A. Honest CVSS Handling (`nil` vs. `0.0`)

In `backend/internal/models/models.go` and `backend/internal/services/risk.go`, `CVSSScore` is modeled as a nullable pointer (`*float64`). When a finding arrives without a score—such as from a manual audit or partial CSV export—it remains `nil` and renders as `Unrated (N/A)`. Only an explicit `0.0` score maps to `None`, while scores between `0.1` and `10.0` map strictly to standard CVSS v3 severity bands (`Low`, `Medium`, `High`, `Critical`).

### B. Safe Authorised Simulations (Zero-Exploit Design)

Offensively validating security controls carries inherent risk if poorly constrained. CYBERGUARD X enforces hard-coded backend safety guardrails in `backend/internal/simulations/engine.go`:

1. **No Arbitrary Exploits or Destructive Payloads:** Simulations never execute OS commands, credential dumping, ransomware behaviors, persistence mechanisms, or data exfiltration.
2. **Authorised Lab-Only Enforcement:** Target assets must explicitly carry `is_authorised_lab = true`.
3. **Public IP Blocklist:** `services.IsPublicIPOrExternalTarget` inspects IPv4/IPv6 addresses, CIDRs, and hostnames, blocking simulations and Nmap discovery against any routable public IP or external domain.
4. **Human Authorisation Gate:** Requires explicit confirmation by an `Admin` or `Security Analyst` before generating synthetic `[SIMULATED]` telemetry events tagged with a unique correlation `Test ID` (e.g., `SIM-2026-A1B2C3D4`).

### C. Detection Validation Through Telemetry Correlation

Instead of falsely claiming continuous live endpoint monitoring without an agent, CYBERGUARD X implements transparent **batch telemetry correlation**:

- Analysts export SIEM or EDR sample alerts (`CSV` or `JSON`) and upload them to `/detections`.
- The backend matches incoming `test_id` fields against executed simulations, transitioning status from `Missed` to `Detected`.
- When timestamps are present on both sides, CYBERGUARD X computes `detection_delay_seconds`, giving Blue Teams concrete metrics: **Total Scenarios**, **Detected**, **Missed**, **Detection Rate (%)**, and **Average Detection Delay**.

### D. Transparent CyberGuard Risk Priority Score (0–100)

Rather than relabeling custom heuristics as CVSS, CYBERGUARD X explicitly names its prioritization metric the **CyberGuard Risk Priority Score (0–100)** and exposes its weights in the UI and Settings:

- **50% CVSS / Severity Exposure** (discounted when `In Progress` or `Accepted Risk`, and `0` when `Resolved`)
- **30% Asset Business Criticality** (`Critical`, `High`, `Medium`, `Low`)
- **20% Unresolved Remediation Exposure** (scales with unresolved finding density)

![CYBERGUARD X Risk Analytics](screenshots/analytics.png)

---

## 4. Reporting, Auditability, and Containerized Delivery

Every security-relevant action—logins, failed logins, logouts, asset changes, vulnerability imports, blocked or executed simulations, remediation updates, and report exports—writes an immutable record to `audit_logs`.

Analysts and leadership can export live SQLite records into **PDF** (rendered via `go-pdf/fpdf`) and **CSV** across six templates:
- Executive Security Summary
- Asset Inventory Report
- Vulnerability Assessment Report
- Security Simulation Report
- Detection Validation Report
- Remediation Report

For deployment, `docker-compose.yml` builds an Alpine Go backend (with `nmap` pre-installed) and an Nginx-served React frontend with persistent volumes for the SQLite database and generated reports.

---

## 5. Verification & Results

Before delivery, CYBERGUARD X was validated across both automated backend tests and live end-to-end browser workflows:

- **`go test ./...`:** Verified authentication & RBAC enforcement, asset CRUD & IP validation, CVSS severity boundaries, CSV/JSON/OpenVAS XML/Nmap XML/event parsing, simulation public-IP guardrails, detection matching, risk score calculations, and PDF/CSV report generation and download.
- **`go vet ./...` & `tsc -b && vite build`:** Passed cleanly with zero compilation warnings or errors.
- **Live Full-Stack UI Verification:** Exercised all 10 SOC sidebar modules and Login screen against a running Go + SQLite backend with zero console or HTTP `>= 400` errors.

---

## 6. Conclusion

**CYBERGUARD X** demonstrates that a cybersecurity management platform does not need complex enterprise infrastructure to deliver meaningful operational discipline. By uniting asset context, strict CVSS hygiene, safe synthetic validation, measurable detection coverage, transparent risk scoring, and automated PDF/CSV reporting, it provides SOC analysts, engineering teams, and cybersecurity students with a practical, verifiable foundation for modern cyber defence.

**Source Code & Documentation:** [github.com/sivabharathi0211/cyberguard-x](https://github.com/sivabharathi0211/cyberguard-x)
