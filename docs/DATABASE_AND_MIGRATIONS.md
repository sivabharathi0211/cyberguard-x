# CYBERGUARD X — Database Design & Migrations

## Engine & ORM

- **Database**: SQLite (pure-Go `github.com/glebarez/sqlite` driver — zero CGO dependencies on Windows, Linux, or Alpine containers)
- **ORM**: GORM (`gorm.io/gorm`)
- **Foreign Keys**: Explicitly enabled via `PRAGMA foreign_keys = ON;` in `backend/migrations/migrate.go`.

## Tables & Models

1. `users` — Authentication accounts, bcrypt password hashes, RBAC roles (`Admin`, `Security Analyst`, `Viewer`), `must_change_password`, `is_demo_account`.
2. `assets` — Inventoried IT systems (`name`, `ip_or_hostname`, `asset_type`, `operating_system`, `environment`, `owner`, `business_criticality`, `is_authorised_lab`).
3. `vulnerabilities` — Findings linked to `assets.id` (`ON DELETE CASCADE`) and optionally `scans.id`; nullable `cvss_score` (`*float64`) preserves missing scores separately from `0.0`.
4. `scans` — Scan and import execution records (`Nmap`, `OpenVAS`, `CSV`, `JSON`).
5. `simulations` — Authorised safe simulation definitions with unique `test_id`, `authorised_confirmed`, `is_simulated`, and `status`.
6. `security_events` — Both synthetic simulation outputs (`Source = "Simulation"`) and imported SIEM/EDR sample events (`Source = "Imported"`).
7. `detection_results` — Correlates `simulations` against imported `security_events` by `test_id`, recording `Detected`/`Missed` and `detection_delay_seconds`.
8. `remediation_tasks` — Tracks remediation workflow (`Open`, `In Progress`, `Resolved`, `Accepted Risk`), assignee, due date, and notes.
9. `reports` — Metadata and file references for generated PDF and CSV reports.
10. `audit_logs` — Immutable audit trail of logins, logouts, CRUD changes, imports, simulations, and report generation.
11. `platform_settings` — Runtime configuration (organization name, lab-only flag, Nmap path, and CyberGuard Risk Priority Score weights).

## How Migrations & Seeding Work

Migrations and initial seeding run **automatically** on server startup inside `backend/cmd/server/main.go`:

1. `migrations.Run(db)` executes `PRAGMA foreign_keys = ON;` and `db.AutoMigrate(...)` for all 11 models.
2. `migrations.Seed(db)` checks if `users` has `0` rows; if empty, it populates demo users, 6 assets (3 authorised lab + 3 production), 2 baseline scans, 8 vulnerabilities, 3 safe simulations, 5 security events, 3 detection results, 4 remediation tasks, audit logs, and default settings.

To reset the database cleanly during local development:

```bash
rm backend/cyberguard.db
```

Restarting the backend recreates the SQLite file, runs migrations, and seeds fresh demo data.
