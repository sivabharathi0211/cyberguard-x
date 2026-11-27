# CYBERGUARD X — REST API Documentation

Base URL (Local Dev): `http://localhost:8080/api`  
Base URL (Docker Compose): `http://localhost:3000/api` (proxied via Nginx to backend `:8080`)

All protected endpoints require header:
```http
Authorization: Bearer <jwt_token>
```

## 1. Health & Authentication

| Method | Endpoint | Access | Description |
|---|---|---|---|
| `GET` | `/api/health` | Public | Health check |
| `POST` | `/api/auth/login` | Public | Authenticate with `{username, password}` and receive JWT |
| `POST` | `/api/auth/logout` | Authenticated | Record logout audit log |
| `GET` | `/api/auth/me` | Authenticated | Return current user profile |
| `POST` | `/api/auth/change-password` | Authenticated | Change current user password (`{current_password, new_password}`) |
| `GET` | `/api/users` | Admin | List RBAC users |
| `POST` | `/api/users` | Admin | Create new user (`Admin`, `Security Analyst`, `Viewer`) |

## 2. Dashboard

- `GET /api/dashboard`: Returns live SQLite KPI metrics (`total_assets`, `total_vulnerabilities`, `critical_vulnerabilities`, `high_vulnerabilities`, `active_security_simulations`, `detection_success_rate`, `pending_remediation_tasks`, `overdue_remediation_tasks`, `overall_security_risk_score`), `severity_distribution`, `risk_trend`, `recent_security_events`, `recent_scans`, `top_vulnerable_assets`, and `remediation_progress`.

## 3. Asset Management

- `GET /api/assets` — Supports `page`, `limit`, `search`, `asset_type`, `criticality`, `environment`, `is_authorised_lab`, `sort_by`, `order`.
- `POST /api/assets` — Admin / Security Analyst. Validates IP/hostname, asset type, criticality, and blocks marking public IPs as authorised lab targets.
- `GET /api/assets/:id` — Returns asset, linked vulnerabilities, and computed `CyberGuard Risk Priority Score`.
- `PUT /api/assets/:id` — Admin / Security Analyst.
- `DELETE /api/assets/:id` — Admin / Security Analyst.

## 4. Vulnerability Assessment & Scans

- `GET /api/vulnerabilities` — Supports `page`, `limit`, `search`, `severity`, `status`, `asset_id`, `source`, `sort_by`, `order`.
- `POST /api/vulnerabilities` — Admin / Security Analyst. Derives severity from CVSS (`9.0-10.0` Critical, `7.0-8.9` High, `4.0-6.9` Medium, `0.1-3.9` Low, `0.0` None). Missing CVSS remains `null` (`Unrated`).
- `GET /api/vulnerabilities/:id`
- `PUT /api/vulnerabilities/:id` — Admin / Security Analyst.
- `DELETE /api/vulnerabilities/:id` — Admin / Security Analyst.
- `POST /api/vulnerabilities/import` — Multipart `file` (`.csv`, `.json`, or Greenbone/OpenVAS `.xml`).
- `GET /api/scans` — Returns scan history plus local `nmap_available` status.
- `POST /api/scans/import` — Multipart XML (`nmap` or `openvas`) OR JSON `{target, authorised}` for private/lab Nmap discovery (returns `503` with setup guide if `nmap` binary is unavailable).

## 5. Authorised Security Simulations

- `GET /api/simulations` — Lists simulations, safe scenario catalog, and `authorised_assets`.
- `POST /api/simulations` — Admin / Security Analyst. Enforces lab-only asset + non-public IP + explicit `authorised_confirmed: true`.
- `POST /api/simulations/:id/run` — Admin / Security Analyst. Generates a harmless synthetic `SecurityEvent` and initializes `DetectionResult`.

## 6. Detection Validation

- `GET /api/detections` — Lists `DetectionResult` correlation records and `SecurityEvent` logs.
- `POST /api/detections/import` — Multipart CSV/JSON or JSON `{batch_name, events}` matching `test_id` against simulations and computing `detection_delay_seconds`.
- `GET /api/detections/analytics` — Returns `total_scenarios`, `detected_scenarios`, `missed_scenarios`, `detection_rate_percent`, `average_detection_delay`.

## 7. Risk Analytics

- `GET /api/analytics` — Returns transparent `CyberGuard Risk Priority Score` weights & formula, `asset_risk_ranking`, `critical_exposure`, `severity_distribution`, `risk_trend`, and `remediation_performance`.

## 8. Remediation Management

- `GET /api/remediation` — Supports `page`, `limit`, `search`, `status`, `priority`, `overdue=true`.
- `POST /api/remediation` — Admin / Security Analyst.
- `PUT /api/remediation/:id` — Admin / Security Analyst. Updates status (`Open`, `In Progress`, `Resolved`, `Accepted Risk`) and syncs linked vulnerability status.

## 9. Reports

- `GET /api/reports` — Lists generated reports and supported templates.
- `POST /api/reports/generate` — Admin / Security Analyst. Body: `{report_type, format: "PDF" | "CSV", title?}`.
- `GET /api/reports/:id/download` — Downloads generated PDF or CSV report file.

## 10. Audit Logs & Settings

- `GET /api/audit-logs` — Searchable & filterable by `search`, `action`, `resource`, `result`, `page`, `limit`.
- `GET /api/settings` — Returns platform settings and integration diagnostics.
- `PUT /api/settings` — Admin only. Updates platform settings (`{settings: {...}}`).
