# CYBERGUARD X: An Integrated Cyber Defence, Safe Security Simulation, and Detection Validation Framework

**Authors:** Siva Bharathi R  
**Department / Institution:** Cybersecurity Full-Stack Capstone Project  
**Repository:** https://github.com/sivabharathi0211/cyberguard-x

---

## Abstract

Organizations and academic cybersecurity laboratories frequently operate with fragmented security tooling, where asset inventories, vulnerability scanner reports, Security Information and Event Management (SIEM) validation tests, and remediation tracking remain disconnected. Existing platforms often obscure missing severity ratings by defaulting absent Common Vulnerability Scoring System (CVSS) values to zero, lack context-aware prioritization across business assets, or introduce operational risk when simulating adversarial behaviors. This paper presents **CYBERGUARD X**, an integrated full-stack cyber defence and safe security validation platform engineered with **Golang (Gin, GORM, SQLite)** and **React (TypeScript, Vite, Tailwind CSS, Recharts)**. The system unifies asset management, multi-format vulnerability ingestion (CSV, JSON, Greenbone/OpenVAS XML, and Nmap XML), strict lab-only synthetic security simulations, batch telemetry detection validation, transparent risk-priority scoring, SLA-driven remediation workflows, immutable audit logging, and automated PDF/CSV reporting. Automated unit and HTTP integration tests alongside live browser verification confirm that CYBERGUARD X enforces role-based access control, blocks unsafe simulations against public or non-lab targets, preserves unrated CVSS distinctions, and accurately measures detection coverage and latency.

**Index Terms:** Cybersecurity Operations Center (SOC), Vulnerability Management, Purple Teaming, Detection Validation, CVSS, Risk Prioritization, Role-Based Access Control (RBAC), Full-Stack Security Engineering.

---

## I. Introduction

Modern security operations require continuous alignment between **defensive visibility** (knowing which assets exist, which vulnerabilities affect them, and how fast teams remediate flaws) and **validation** (verifying that detective controls actually alert on expected telemetry). In practice, small-to-medium enterprises (SMEs) and university cyber ranges face four persistent barriers:

1. **Tooling Fragmentation:** Asset lists, Nmap discovery outputs, Greenbone/OpenVAS vulnerability exports, and remediation checklists live in separate silos without unified relational traceability.
2. **Context-Blind Vulnerability Prioritization:** Relying solely on raw CVSS base scores fails to account for the business criticality of the underlying asset or whether remediation is already underway.
3. **Score Ambiguity:** Converting missing CVSS scores into `0.0` conflates *unassessed findings* with *verified zero-impact findings*.
4. **Unsafe Validation Practices:** Testing SIEM or Endpoint Detection and Response (EDR) rules with live exploit tooling creates unacceptable risk of service disruption, unauthorized network scanning, or unintended lateral impact.

**CYBERGUARD X** addresses these gaps through a cohesive, locally runnable, containerized Security Operations Center (SOC) platform built around strict safety guardrails and transparent security metrics.

---

## II. Related Work & Problem Gap

Commercial Vulnerability Management (VM) and Breach and Attack Simulation (BAS) tools address parts of this lifecycle independently, yet often require high licensing costs, external cloud telemetry agents, or heavy infrastructure footprints unsuitable for controlled academic labs and lean SOC teams. Conversely, open-source scanners such as **Nmap** and **Greenbone/OpenVAS** excel at discovery and enumeration but do not provide integrated remediation SLA tracking, safe synthetic alert correlation, or executive PDF/CSV reporting out of the box. CYBERGUARD X bridges this gap by integrating standard scanner import formats with a lightweight, auditable control plane.

---

## III. Proposed System Architecture

CYBERGUARD X adopts a decoupled three-tier architecture designed for zero-configuration local execution and reproducible Docker Compose deployment:

```text
+-----------------------------------+        HTTP /api/*         +----------------------------------------+
|  Presentation Tier                |  ----------------------->  |  Application Tier                      |
|  React 18 + TypeScript + Vite     |   (Vite Proxy / Nginx)     |  Golang 1.26 + Gin Web Framework       |
|  - Tailwind SOC Interface         |                            |  - JWT (HS256) & RBAC Middleware       |
|  - Recharts Data Visualizations   |                            |  - Lab-Only Simulation Guardrails      |
|  - Axios Auth Interceptor         |                            |  - CSV / JSON / OpenVAS / Nmap Parsers |
+-----------------------------------+                            |  - PDF (go-pdf/fpdf) & CSV Generator   |
                                                                 +-------------------+--------------------+
                                                                                     |
                                                                               GORM ORM
                                                                                     |
                                                                                     v
                                                                 +----------------------------------------+
                                                                 |  Persistence Tier                      |
                                                                 |  SQLite (glebarez/sqlite pure-Go)      |
                                                                 |  - 11 Normalized Tables + Foreign Keys |
                                                                 +----------------------------------------+
```

### A. Persistence Layer
The database layer uses **SQLite** via the pure-Go `glebarez/sqlite` driver with `PRAGMA foreign_keys = ON;` enforced at startup. Eleven normalized tables store `users`, `assets`, `vulnerabilities`, `scans`, `simulations`, `security_events`, `detection_results`, `remediation_tasks`, `reports`, `audit_logs`, and `platform_settings`.

### B. Security & Access Control
User passwords are salted and hashed with `bcrypt`. Authentication issues `HS256`-signed JSON Web Tokens (JWTs) validated by backend middleware (`AuthRequired`), while `RequireRoles` enforces three RBAC tiers: `Admin`, `Security Analyst`, and `Viewer`.

---

## IV. Core Methodology & Algorithms

### A. Strict CVSS Severity Mapping & Unrated Preservation
To prevent fabricated risk data, CYBERGUARD X represents `CVSSScore` as a nullable floating-point pointer (`*float64`). When present ($0.0 \le s \le 10.0$), severity is deterministically mapped according to CVSS v3 ranges:

$$\text{Severity}(s) = \begin{cases} \text{Critical}, & 9.0 \le s \le 10.0 \\ \text{High}, & 7.0 \le s \le 8.9 \\ \text{Medium}, & 4.0 \le s \le 6.9 \\ \text{Low}, & 0.1 \le s \le 3.9 \\ \text{None}, & s = 0.0 \end{cases}$$

When $s$ is absent (`nil`), the finding is preserved without inventing a numeric score (`Unrated (N/A)`), distinctly separating unscored findings from explicit `0.0` scores.

### B. Lab-Only Simulation Safety Guardrails
Before any synthetic simulation executes, `ValidateSafetyGuardrails` enforces four mandatory invariants:
1. **Explicit Lab Designation:** Target asset must have `is_authorised_lab == true`.
2. **Non-Public IP Enforcement:** Target addresses are validated against RFC 1918 private ranges, loopback, link-local, or `.local`/`.lab` internal hostnames; routable public IPv4/IPv6 addresses and external domains are rejected (`HTTP 403`).
3. **Authorised Confirmation:** An `Admin` or `Security Analyst` must explicitly assert `authorised_confirmed == true`.
4. **Non-Destructive Telemetry Only:** Simulations generate synthetic `[SIMULATED]` database events tagged with a unique correlation `TestID` (`SIM-YYYY-XXXXXXXX`) without spawning exploits, shells, or network attack traffic.

### C. Batch Detection Validation & Latency Measurement
Analysts import exported SIEM or EDR logs (CSV/JSON) into `/api/detections/import`. Events containing a `test_id` matching an executed simulation update the corresponding `DetectionResult` from `Missed` to `Detected`. When timestamps exist on both simulation execution ($t_{\text{sim}}$) and imported alert ($t_{\text{det}}$), detection delay is computed as:

$$\Delta t = \max(0,\; t_{\text{det}} - t_{\text{sim}})$$

Aggregated validation metrics report total evaluated scenarios, detected count, missed count, detection success rate ($\text{Detected} / \text{Total} \times 100\%$), and mean detection delay. Importantly, the UI explicitly labels this workflow as **imported telemetry validation** rather than claiming continuous live endpoint monitoring.

### D. CyberGuard Risk Priority Score (0–100)
To rank assets beyond raw CVSS, CYBERGUARD X computes a transparent, configurable **CyberGuard Risk Priority Score** (explicitly distinct from official CVSS):

$$\text{RiskScore}(a) = \min\Big(100,\; w_{\text{cvss}} \cdot C_{\text{sev}}(a) + w_{\text{crit}} \cdot B_{\text{crit}}(a) + w_{\text{rem}} \cdot R_{\text{open}}(a)\Big)$$

where default weights are $w_{\text{cvss}} = 0.50$, $w_{\text{crit}} = 0.30$, and $w_{\text{rem}} = 0.20$ (configurable by an `Admin` in Settings). Status multipliers scale active vulnerability exposure (`Open`: $1.0$, `In Progress`: $0.65$, `Accepted Risk`: $0.20$, `Resolved`: $0.0$), ensuring remediated findings immediately reduce asset risk scores.

---

## V. Implementation & Verification

The platform was implemented across 10 interactive frontend modules (Dashboard, Asset Management, Vulnerability Assessment, Security Simulations, Detection Validation, Risk Analytics, Remediation Management, Reports, Audit Logs, and Settings) and corresponding REST API endpoints.

### Verification Summary
1. **Static Verification:** `gofmt`, `go vet ./...`, and TypeScript production compilation (`tsc -b && vite build`) passed with zero errors.
2. **Backend Unit & HTTP Integration Tests (`go test ./...`):** Verified JWT/bcrypt authentication, `Viewer` RBAC `403` enforcement, IP validation, CVSS boundary classification (`nil` vs `0.0`), CSV/JSON/OpenVAS XML/Nmap XML/security-event parsing, blocking of non-lab/public-IP simulations, detection `test_id` matching, asset risk calculation, and PDF/CSV report generation and download.
3. **Live Full-Stack UI Verification:** Exercised Login and all 10 SOC views against a live Go + SQLite server on localhost, including live PDF generation, with zero browser console errors and zero failed HTTP requests ($\ge 400$).
4. **Container Validation:** `docker-compose.yml` (Nginx frontend + Alpine Go backend with bundled `nmap`) passed `docker compose config -q`.

---

## VI. Limitations & Future Scope

- **Telemetry Ingestion:** Current detection validation processes imported CSV/JSON log batches; future work includes integrating live webhook/Syslog consumers and OpenTelemetry alert streams.
- **Scanner Availability:** Host-level Nmap execution relies on the `nmap` binary being present on `PATH` (pre-installed in the Docker backend image, while bare-metal hosts without Nmap gracefully fall back to Nmap `-oX` XML import).
- **Database Concurrency:** SQLite fits single-node deployments and labs cleanly; enterprise multi-replica scaling can switch the GORM driver to PostgreSQL with minimal code changes.

---

## VII. Conclusion

**CYBERGUARD X** delivers a practical, security-conscious architecture that bridges vulnerability management and safe purple-team validation. Through strict CVSS data hygiene, lab-only simulation guardrails, quantifiable detection correlation, transparent business-weighted risk scoring, and automated PDF/CSV reporting, it provides SOC teams and cybersecurity educators with an auditable, reproducible platform for cyber defence validation.

---

## References

1. FIRST.org, *Common Vulnerability Scoring System (CVSS) Specification Document*, v3.1.
2. Rekhter, Y., Moskowitz, B., Karrenberg, D., de Groot, G. J., and Lear, E., *Address Allocation for Private Internets*, IETF RFC 1918.
3. Lyon, G., *Nmap Network Scanning: The Official Nmap Project Guide to Network Discovery and Security Scanning*.
4. Greenbone Networks, *Greenbone Vulnerability Management (OpenVAS) XML Report Format Documentation*.
5. Gin Web Framework & GORM Documentation for Go (`github.com/gin-gonic/gin`, `gorm.io/gorm`).
