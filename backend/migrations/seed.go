package migrations

import (
	"log"
	"time"

	"cyberguard-x/internal/models"

	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"
)

func floatPtr(v float64) *float64 {
	return &v
}

func timePtr(v time.Time) *time.Time {
	return &v
}

func uintPtr(v uint) *uint {
	return &v
}

// Seed populates initial demo users, assets, vulnerabilities, scans, simulations,
// security events, detection results, remediation tasks, audit logs, and settings
// when the database is empty.
func Seed(db *gorm.DB) error {
	var userCount int64
	if err := db.Model(&models.User{}).Count(&userCount).Error; err != nil {
		return err
	}
	if userCount > 0 {
		return nil
	}

	log.Println("[SEED] Populating initial CyberGuard X demo dataset...")

	now := time.Now().UTC()

	// 1. Users (Demo credentials clearly marked)
	adminHash, _ := bcrypt.GenerateFromPassword([]byte("CyberGuard@2026!"), bcrypt.DefaultCost)
	analystHash, _ := bcrypt.GenerateFromPassword([]byte("Analyst@2026!"), bcrypt.DefaultCost)
	viewerHash, _ := bcrypt.GenerateFromPassword([]byte("Viewer@2026!"), bcrypt.DefaultCost)

	users := []models.User{
		{
			Username:           "admin",
			Email:              "admin@cyberguard-x.local",
			PasswordHash:       string(adminHash),
			FullName:           "SOC Lead Administrator (Demo)",
			Role:               "Admin",
			MustChangePassword: true,
			IsDemoAccount:      true,
			Active:             true,
		},
		{
			Username:           "analyst",
			Email:              "analyst@cyberguard-x.local",
			PasswordHash:       string(analystHash),
			FullName:           "Blue Team Security Analyst (Demo)",
			Role:               "Security Analyst",
			MustChangePassword: false,
			IsDemoAccount:      true,
			Active:             true,
		},
		{
			Username:           "viewer",
			Email:              "viewer@cyberguard-x.local",
			PasswordHash:       string(viewerHash),
			FullName:           "Executive Risk Viewer (Demo)",
			Role:               "Viewer",
			MustChangePassword: false,
			IsDemoAccount:      true,
			Active:             true,
		},
	}
	if err := db.Create(&users).Error; err != nil {
		return err
	}

	// 2. Assets (Mix of Production and explicitly authorised Lab assets)
	assets := []models.Asset{
		{
			Name:                "lab-auth-gateway-01",
			IPOrHostname:        "10.10.20.11",
			AssetType:           "Server",
			OperatingSystem:     "Ubuntu 22.04 LTS",
			Environment:         "Lab",
			Owner:               "SecOps Lab Team",
			BusinessCriticality: "Critical",
			IsAuthorisedLab:     true,
			Description:         "Authorised cyber range authentication gateway used for safe purple-team telemetry validation.",
			CreatedAt:           now.Add(-25 * 24 * time.Hour),
		},
		{
			Name:                "prod-core-db-01",
			IPOrHostname:        "192.168.50.10",
			AssetType:           "Database",
			OperatingSystem:     "RHEL 9.3",
			Environment:         "Production",
			Owner:               "Database Platform Eng",
			BusinessCriticality: "Critical",
			IsAuthorisedLab:     false,
			Description:         "Primary PostgreSQL customer ledger database cluster.",
			CreatedAt:           now.Add(-24 * 24 * time.Hour),
		},
		{
			Name:                "prod-portal-webapp",
			IPOrHostname:        "192.168.50.25",
			AssetType:           "Web Application",
			OperatingSystem:     "Debian 12 / Nginx",
			Environment:         "Production",
			Owner:               "Digital Banking Squad",
			BusinessCriticality: "High",
			IsAuthorisedLab:     false,
			Description:         "Internal customer self-service web portal behind reverse proxy.",
			CreatedAt:           now.Add(-20 * 24 * time.Hour),
		},
		{
			Name:                "lab-win-workstation-04",
			IPOrHostname:        "172.16.40.14",
			AssetType:           "Workstation",
			OperatingSystem:     "Windows 11 Enterprise",
			Environment:         "Lab",
			Owner:               "Endpoint Detection Lab",
			BusinessCriticality: "Medium",
			IsAuthorisedLab:     true,
			Description:         "Authorised EDR validation endpoint in isolated lab VLAN.",
			CreatedAt:           now.Add(-18 * 24 * time.Hour),
		},
		{
			Name:                "core-edge-fw-01",
			IPOrHostname:        "10.0.0.1",
			AssetType:           "Network Device",
			OperatingSystem:     "FortiOS 7.4",
			Environment:         "Production",
			Owner:               "Network Security Ops",
			BusinessCriticality: "Critical",
			IsAuthorisedLab:     false,
			Description:         "Internal segmentation perimeter firewall.",
			CreatedAt:           now.Add(-15 * 24 * time.Hour),
		},
		{
			Name:                "lab-cloud-k8s-node",
			IPOrHostname:        "10.10.20.42",
			AssetType:           "Cloud Asset",
			OperatingSystem:     "Amazon Linux 2023",
			Environment:         "Lab",
			Owner:               "Cloud Security Engineering",
			BusinessCriticality: "High",
			IsAuthorisedLab:     true,
			Description:         "Authorised lab container host for runtime anomaly simulation testing.",
			CreatedAt:           now.Add(-12 * 24 * time.Hour),
		},
	}
	if err := db.Create(&assets).Error; err != nil {
		return err
	}

	// 3. Scans
	scans := []models.Scan{
		{
			Name:          "Baseline OpenVAS Lab Range Scan",
			ScanType:      "OpenVAS",
			Target:        "10.10.20.0/24",
			Status:        "Completed",
			FindingsCount: 4,
			ImportedBy:    "admin",
			Summary:       "Imported Greenbone/OpenVAS XML baseline report for authorised lab VLAN.",
			CreatedAt:     now.Add(-10 * 24 * time.Hour),
		},
		{
			Name:          "Nmap Authorised Subnet Discovery",
			ScanType:      "Nmap",
			Target:        "192.168.50.0/24",
			Status:        "Completed",
			FindingsCount: 3,
			ImportedBy:    "analyst",
			Summary:       "Authorised internal network service inventory scan.",
			CreatedAt:     now.Add(-5 * 24 * time.Hour),
		},
	}
	if err := db.Create(&scans).Error; err != nil {
		return err
	}

	// 4. Vulnerabilities (Realistic CVSS distribution + one explicitly unrated/missing CVSS)
	vulns := []models.Vulnerability{
		{
			Title:                     "OpenSSH RegreSSHion Remote Code Execution",
			CVEID:                     "CVE-2024-6387",
			Description:               "Signal handler race condition in OpenSSH sshd allowing unauthenticated execution under specific conditions.",
			AssetID:                   assets[0].ID,
			CVSSScore:                 floatPtr(9.8),
			Severity:                  "Critical",
			DetectionDate:             now.Add(-14 * 24 * time.Hour),
			RemediationRecommendation: "Upgrade OpenSSH server package to patched 9.8p1+ release and restrict SSH exposure to bastion jump hosts.",
			Status:                    "Open",
			Source:                    "OpenVAS",
			ScanID:                    uintPtr(scans[0].ID),
		},
		{
			Title:                     "PostgreSQL Privilege Escalation via Extension Search Path",
			CVEID:                     "CVE-2024-7348",
			Description:               "Improper search_path handling during pg_dump / extension execution on production ledger DB.",
			AssetID:                   assets[1].ID,
			CVSSScore:                 floatPtr(8.8),
			Severity:                  "High",
			DetectionDate:             now.Add(-11 * 24 * time.Hour),
			RemediationRecommendation: "Apply PostgreSQL minor security update and enforce restrict_nonsystem_relation_kind.",
			Status:                    "In Progress",
			Source:                    "OpenVAS",
			ScanID:                    uintPtr(scans[0].ID),
		},
		{
			Title:                     "TLS 1.0 / Weak Cipher Suite Enabled on Edge Firewall Management",
			CVEID:                     "CVE-2023-48795",
			Description:               "Legacy SSH/TLS ciphers including Terrapin prefix truncation exposure detected on management interface.",
			AssetID:                   assets[4].ID,
			CVSSScore:                 floatPtr(7.4),
			Severity:                  "High",
			DetectionDate:             now.Add(-9 * 24 * time.Hour),
			RemediationRecommendation: "Disable CBC/Encrypt-then-MAC vulnerable suites and upgrade FortiOS to 7.4.3+.",
			Status:                    "Open",
			Source:                    "Nmap",
			ScanID:                    uintPtr(scans[1].ID),
		},
		{
			Title:                     "HTTP/2 Rapid Reset Denial of Service Exposure",
			CVEID:                     "CVE-2023-44487",
			Description:               "Reverse proxy allows excessive HTTP/2 stream resets without strict rate limits.",
			AssetID:                   assets[2].ID,
			CVSSScore:                 floatPtr(7.5),
			Severity:                  "High",
			DetectionDate:             now.Add(-8 * 24 * time.Hour),
			RemediationRecommendation: "Update Nginx to >= 1.25.3 and configure keepalive_requests and HTTP/2 max_concurrent_streams.",
			Status:                    "Resolved",
			Source:                    "JSON",
		},
		{
			Title:                     "Unquoted Windows Service Path in Lab Telemetry Agent",
			CVEID:                     "CVE-2024-21351",
			Description:               "Service binary path contains spaces without enclosing quotes in authorised lab workstation.",
			AssetID:                   assets[3].ID,
			CVSSScore:                 floatPtr(5.9),
			Severity:                  "Medium",
			DetectionDate:             now.Add(-6 * 24 * time.Hour),
			RemediationRecommendation: "Update registry ImagePath value with enclosing double quotes.",
			Status:                    "Open",
			Source:                    "CSV",
		},
		{
			Title:                     "Missing Strict-Transport-Security Header on Portal",
			CVEID:                     "",
			Description:               "HSTS response header absent on internal portal HTTPS virtual host.",
			AssetID:                   assets[2].ID,
			CVSSScore:                 floatPtr(3.7),
			Severity:                  "Low",
			DetectionDate:             now.Add(-4 * 24 * time.Hour),
			RemediationRecommendation: "Add Strict-Transport-Security header with max-age=31536000; includeSubDomains.",
			Status:                    "Accepted Risk",
			Source:                    "Manual",
		},
		{
			Title:                     "Container Runtime Daemon Exposed on Internal Lab Interface",
			CVEID:                     "CVE-2024-21626",
			Description:               "Lab Kubernetes worker node containerd/runc version prior to fd-leak fix.",
			AssetID:                   assets[5].ID,
			CVSSScore:                 floatPtr(9.1),
			Severity:                  "Critical",
			DetectionDate:             now.Add(-3 * 24 * time.Hour),
			RemediationRecommendation: "Upgrade runc >= 1.1.12 and containerd across lab cluster nodes.",
			Status:                    "In Progress",
			Source:                    "OpenVAS",
			ScanID:                    uintPtr(scans[0].ID),
		},
		{
			Title:                     "Legacy Internal SNMP Community String Review",
			CVEID:                     "",
			Description:               "Custom audit finding without published CVE/CVSS score pending architecture review.",
			AssetID:                   assets[4].ID,
			CVSSScore:                 nil, // Explicitly missing CVSS score
			Severity:                  "Medium",
			DetectionDate:             now.Add(-2 * 24 * time.Hour),
			RemediationRecommendation: "Migrate remaining SNMPv2c read-only monitors to SNMPv3 authPriv.",
			Status:                    "Open",
			Source:                    "Manual",
		},
	}
	if err := db.Create(&vulns).Error; err != nil {
		return err
	}

	// 5. Simulations (Safe synthetic telemetry exercises on authorised lab assets)
	sim1Time := now.Add(-72 * time.Hour)
	sim2Time := now.Add(-48 * time.Hour)
	sim3Time := now.Add(-24 * time.Hour)
	simulations := []models.Simulation{
		{
			TestID:              "SIM-2026-PORT-1001",
			Name:                "Lab Gateway Synthetic Port-Scan Telemetry Check",
			ScenarioType:        "Simulated port-scan event",
			AssetID:             assets[0].ID,
			AuthorisedConfirmed: true,
			ConfirmedBy:         "admin",
			Status:              "Completed",
			ExecutionSummary:    "Generated harmless synthetic port-scan telemetry event (non-intrusive record only) for lab-auth-gateway-01.",
			IsSimulated:         true,
			ExecutedAt:          &sim1Time,
		},
		{
			TestID:              "SIM-2026-AUTH-1002",
			Name:                "Lab Auth Brute-Force Alert Pipeline Validation",
			ScenarioType:        "Simulated repeated failed logins",
			AssetID:             assets[0].ID,
			AuthorisedConfirmed: true,
			ConfirmedBy:         "analyst",
			Status:              "Completed",
			ExecutionSummary:    "Generated harmless synthetic repeated-failed-login telemetry event for SIEM alert rule verification.",
			IsSimulated:         true,
			ExecutedAt:          &sim2Time,
		},
		{
			TestID:              "SIM-2026-PROC-1003",
			Name:                "Lab Endpoint Suspicious Process Telemetry Check",
			ScenarioType:        "Simulated suspicious process execution",
			AssetID:             assets[3].ID,
			AuthorisedConfirmed: true,
			ConfirmedBy:         "admin",
			Status:              "Completed",
			ExecutionSummary:    "Generated harmless synthetic process-creation telemetry event for lab-win-workstation-04.",
			IsSimulated:         true,
			ExecutedAt:          &sim3Time,
		},
	}
	if err := db.Create(&simulations).Error; err != nil {
		return err
	}

	// 6. Security Events (Simulation outputs + Imported sample SIEM logs)
	det1Time := sim1Time.Add(14 * time.Second)
	det2Time := sim2Time.Add(28 * time.Second)
	events := []models.SecurityEvent{
		{
			TestID:       simulations[0].TestID,
			Source:       "Simulation",
			EventType:    "SIMULATED_PORT_SCAN",
			Severity:     "Medium",
			AssetID:      uintPtr(assets[0].ID),
			AssetLabel:   assets[0].IPOrHostname,
			Message:      "[SIMULATED] Harmless synthetic port-scan validation event generated for detection testing.",
			Timestamp:    sim1Time,
			RawPayload:   `{"test_id":"SIM-2026-PORT-1001","simulated":true,"target":"10.10.20.11","scenario":"port_scan"}`,
			SimulationID: uintPtr(simulations[0].ID),
		},
		{
			TestID:       simulations[1].TestID,
			Source:       "Simulation",
			EventType:    "SIMULATED_FAILED_LOGIN_BURST",
			Severity:     "High",
			AssetID:      uintPtr(assets[0].ID),
			AssetLabel:   assets[0].IPOrHostname,
			Message:      "[SIMULATED] Harmless synthetic repeated failed login event generated for SIEM rule check.",
			Timestamp:    sim2Time,
			RawPayload:   `{"test_id":"SIM-2026-AUTH-1002","simulated":true,"target":"10.10.20.11","scenario":"failed_logins"}`,
			SimulationID: uintPtr(simulations[1].ID),
		},
		{
			TestID:       simulations[2].TestID,
			Source:       "Simulation",
			EventType:    "SIMULATED_SUSPICIOUS_PROCESS",
			Severity:     "High",
			AssetID:      uintPtr(assets[3].ID),
			AssetLabel:   assets[3].IPOrHostname,
			Message:      "[SIMULATED] Harmless synthetic suspicious process execution event generated for EDR validation.",
			Timestamp:    sim3Time,
			RawPayload:   `{"test_id":"SIM-2026-PROC-1003","simulated":true,"target":"172.16.40.14","scenario":"suspicious_process"}`,
			SimulationID: uintPtr(simulations[2].ID),
		},
		{
			TestID:     simulations[0].TestID,
			Source:     "Imported",
			EventType:  "SIEM_NET_SCAN_ALERT",
			Severity:   "Medium",
			AssetID:    uintPtr(assets[0].ID),
			AssetLabel: assets[0].IPOrHostname,
			Message:    "Imported SIEM sample alert: Network reconnaissance signature matched test_id SIM-2026-PORT-1001.",
			Timestamp:  det1Time,
			RawPayload: `{"test_id":"SIM-2026-PORT-1001","siem_rule":"NET-SCAN-01","source":"imported_sample"}`,
		},
		{
			TestID:     simulations[1].TestID,
			Source:     "Imported",
			EventType:  "SIEM_AUTH_BRUTEFORCE_ALERT",
			Severity:   "High",
			AssetID:    uintPtr(assets[0].ID),
			AssetLabel: assets[0].IPOrHostname,
			Message:    "Imported SIEM sample alert: Threshold auth failure alert matched test_id SIM-2026-AUTH-1002.",
			Timestamp:  det2Time,
			RawPayload: `{"test_id":"SIM-2026-AUTH-1002","siem_rule":"AUTH-BRUTE-04","source":"imported_sample"}`,
		},
	}
	if err := db.Create(&events).Error; err != nil {
		return err
	}

	// 7. Detection Results (2 Detected, 1 Missed so Detection Rate = 66.7%)
	delay1 := 14.0
	delay2 := 28.0
	detections := []models.DetectionResult{
		{
			SimulationID:          simulations[0].ID,
			TestID:                simulations[0].TestID,
			ScenarioName:          simulations[0].Name,
			ExpectedEventType:     "SIMULATED_PORT_SCAN",
			Detected:              true,
			Status:                "Detected",
			MatchedEventID:        uintPtr(events[3].ID),
			SimulationTimestamp:   sim1Time,
			DetectionTimestamp:    &det1Time,
			DetectionDelaySeconds: &delay1,
			ImportBatchName:       "initial-siem-sample.json",
			Notes:                 "Matched via imported sample SIEM log correlation.",
		},
		{
			SimulationID:          simulations[1].ID,
			TestID:                simulations[1].TestID,
			ScenarioName:          simulations[1].Name,
			ExpectedEventType:     "SIMULATED_FAILED_LOGIN_BURST",
			Detected:              true,
			Status:                "Detected",
			MatchedEventID:        uintPtr(events[4].ID),
			SimulationTimestamp:   sim2Time,
			DetectionTimestamp:    &det2Time,
			DetectionDelaySeconds: &delay2,
			ImportBatchName:       "initial-siem-sample.json",
			Notes:                 "Matched via imported sample SIEM auth rule.",
		},
		{
			SimulationID:        simulations[2].ID,
			TestID:              simulations[2].TestID,
			ScenarioName:        simulations[2].Name,
			ExpectedEventType:   "SIMULATED_SUSPICIOUS_PROCESS",
			Detected:            false,
			Status:              "Missed",
			SimulationTimestamp: sim3Time,
			ImportBatchName:     "initial-siem-sample.json",
			Notes:               "No matching imported telemetry event received yet for SIM-2026-PROC-1003.",
		},
	}
	if err := db.Create(&detections).Error; err != nil {
		return err
	}

	// 8. Remediation Tasks (Include Open, In Progress, Resolved, and 1 Overdue task)
	tasks := []models.RemediationTask{
		{
			Title:           "Patch OpenSSH on lab-auth-gateway-01 (CVE-2024-6387)",
			Description:     "Apply Ubuntu USN security patch for OpenSSH and verify sshd banner version.",
			VulnerabilityID: uintPtr(vulns[0].ID),
			AssetID:         uintPtr(assets[0].ID),
			AssignedTo:      "Arjun K (Linux SRE)",
			DueDate:         timePtr(now.Add(-2 * 24 * time.Hour)), // Overdue!
			Status:          "Open",
			Priority:        "Critical",
			Notes:           "Scheduled emergency maintenance window; waiting on change approval.",
		},
		{
			Title:           "Upgrade PostgreSQL minor version on prod-core-db-01",
			Description:     "Patch CVE-2024-7348 across primary and replica database nodes.",
			VulnerabilityID: uintPtr(vulns[1].ID),
			AssetID:         uintPtr(assets[1].ID),
			AssignedTo:      "Priya M (DBA Lead)",
			DueDate:         timePtr(now.Add(5 * 24 * time.Hour)),
			Status:          "In Progress",
			Priority:        "High",
			Notes:           "Replica failover test completed in staging.",
		},
		{
			Title:           "Enforce HTTP/2 Rapid Reset mitigation on prod-portal-webapp",
			Description:     "Deploy Nginx 1.25.3+ and tune stream reset throttling.",
			VulnerabilityID: uintPtr(vulns[3].ID),
			AssetID:         uintPtr(assets[2].ID),
			AssignedTo:      "Karthik R (Platform Eng)",
			DueDate:         timePtr(now.Add(-4 * 24 * time.Hour)),
			Status:          "Resolved",
			Priority:        "High",
			Notes:           "Verified with load test and response header inspection.",
			CompletedAt:     timePtr(now.Add(-5 * 24 * time.Hour)),
		},
		{
			Title:           "Upgrade container runtime runc on lab-cloud-k8s-node",
			Description:     "Mitigate CVE-2024-21626 container escape vulnerability in lab cluster.",
			VulnerabilityID: uintPtr(vulns[6].ID),
			AssetID:         uintPtr(assets[5].ID),
			AssignedTo:      "Deepak S (Cloud Sec)",
			DueDate:         timePtr(now.Add(3 * 24 * time.Hour)),
			Status:          "In Progress",
			Priority:        "Critical",
			Notes:           "AMI image rebuild running in lab pipeline.",
		},
	}
	if err := db.Create(&tasks).Error; err != nil {
		return err
	}

	// 9. Initial Audit Logs
	auditLogs := []models.AuditLog{
		{
			UserID:     uintPtr(users[0].ID),
			Username:   "admin",
			Action:     "SYSTEM_SEED",
			Resource:   "Database",
			ResourceID: "all",
			Details:    "Initialized CyberGuard X demo environment with baseline assets, vulnerabilities, simulations, and tasks.",
			Result:     "Success",
			IPAddress:  "127.0.0.1",
			CreatedAt:  now.Add(-24 * time.Hour),
		},
		{
			UserID:     uintPtr(users[0].ID),
			Username:   "admin",
			Action:     "SCAN_IMPORT",
			Resource:   "Scan",
			ResourceID: "1",
			Details:    "Imported baseline OpenVAS XML scan results (4 findings).",
			Result:     "Success",
			IPAddress:  "127.0.0.1",
			CreatedAt:  now.Add(-10 * time.Hour),
		},
		{
			UserID:     uintPtr(users[1].ID),
			Username:   "analyst",
			Action:     "SIMULATION_RUN",
			Resource:   "Simulation",
			ResourceID: simulations[1].TestID,
			Details:    "Executed safe synthetic simulation on authorised lab asset lab-auth-gateway-01.",
			Result:     "Success",
			IPAddress:  "127.0.0.1",
			CreatedAt:  now.Add(-6 * time.Hour),
		},
	}
	if err := db.Create(&auditLogs).Error; err != nil {
		return err
	}

	// 10. Default Platform Settings
	settings := []models.PlatformSetting{
		{Key: "organization_name", Value: "CyberGuard X SOC Lab", Description: "Organization name shown on dashboards and exported reports"},
		{Key: "lab_only_simulations", Value: "true", Description: "Enforce strict lab-only authorised asset guardrails for all simulations"},
		{Key: "nmap_binary_path", Value: "nmap", Description: "Executable name or full path for authorised local Nmap discovery"},
		{Key: "risk_weight_cvss", Value: "0.50", Description: "Weight of CVSS severity component in CyberGuard Risk Priority Score"},
		{Key: "risk_weight_criticality", Value: "0.30", Description: "Weight of asset business criticality in CyberGuard Risk Priority Score"},
		{Key: "risk_weight_remediation", Value: "0.20", Description: "Weight of unresolved status factor in CyberGuard Risk Priority Score"},
	}
	if err := db.Create(&settings).Error; err != nil {
		return err
	}

	return nil
}
