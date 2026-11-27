package models

import "time"

// User represents an authenticated CyberGuard X platform user.
type User struct {
	ID                 uint       `gorm:"primaryKey" json:"id"`
	Username           string     `gorm:"size:64;uniqueIndex;not null" json:"username"`
	Email              string     `gorm:"size:128;uniqueIndex;not null" json:"email"`
	PasswordHash       string     `gorm:"size:255;not null" json:"-"`
	FullName           string     `gorm:"size:128;not null" json:"full_name"`
	Role               string     `gorm:"size:32;not null;default:Viewer" json:"role"` // Admin, Security Analyst, Viewer
	MustChangePassword bool       `gorm:"default:false" json:"must_change_password"`
	IsDemoAccount      bool       `gorm:"default:false" json:"is_demo_account"`
	Active             bool       `gorm:"default:true" json:"active"`
	LastLoginAt        *time.Time `json:"last_login_at"`
	CreatedAt          time.Time  `json:"created_at"`
	UpdatedAt          time.Time  `json:"updated_at"`
}

// Asset represents an inventoried IT/security asset.
type Asset struct {
	ID                  uint      `gorm:"primaryKey" json:"id"`
	Name                string    `gorm:"size:128;not null;index" json:"name"`
	IPOrHostname        string    `gorm:"size:255;not null;index" json:"ip_or_hostname"`
	AssetType           string    `gorm:"size:64;not null;index" json:"asset_type"` // Server, Workstation, Network Device, Database, Web Application, Cloud Asset
	OperatingSystem     string    `gorm:"size:128" json:"operating_system"`
	Environment         string    `gorm:"size:64;default:Production" json:"environment"` // Production, Staging, Lab, Development
	Owner               string    `gorm:"size:128" json:"owner"`
	BusinessCriticality string    `gorm:"size:32;not null;default:Medium;index" json:"business_criticality"` // Critical, High, Medium, Low
	IsAuthorisedLab     bool      `gorm:"default:false;index" json:"is_authorised_lab"`
	Description         string    `gorm:"type:text" json:"description"`
	CreatedAt           time.Time `json:"created_at"`
	UpdatedAt           time.Time `json:"updated_at"`

	Vulnerabilities []Vulnerability `gorm:"foreignKey:AssetID" json:"vulnerabilities,omitempty"`
}

// Vulnerability represents a tracked vulnerability associated with an asset.
type Vulnerability struct {
	ID                        uint      `gorm:"primaryKey" json:"id"`
	Title                     string    `gorm:"size:255;not null;index" json:"title"`
	CVEID                     string    `gorm:"size:64;index" json:"cve_id"`
	Description               string    `gorm:"type:text" json:"description"`
	AssetID                   uint      `gorm:"not null;index" json:"asset_id"`
	Asset                     *Asset    `gorm:"foreignKey:AssetID;constraint:OnUpdate:CASCADE,OnDelete:CASCADE;" json:"asset,omitempty"`
	CVSSScore                 *float64  `json:"cvss_score"`                                             // nil means missing/unscored; 0.0 means explicit zero score
	Severity                  string    `gorm:"size:32;not null;default:Unknown;index" json:"severity"` // Critical, High, Medium, Low, Unknown
	DetectionDate             time.Time `gorm:"index" json:"detection_date"`
	RemediationRecommendation string    `gorm:"type:text" json:"remediation_recommendation"`
	Status                    string    `gorm:"size:32;not null;default:Open;index" json:"status"` // Open, In Progress, Resolved, Accepted Risk
	Source                    string    `gorm:"size:64;default:Manual" json:"source"`              // Manual, CSV, JSON, OpenVAS, Nmap
	ScanID                    *uint     `gorm:"index" json:"scan_id"`
	CreatedAt                 time.Time `json:"created_at"`
	UpdatedAt                 time.Time `json:"updated_at"`
}

// Scan records an authorised discovery or imported scanner run.
type Scan struct {
	ID            uint      `gorm:"primaryKey" json:"id"`
	Name          string    `gorm:"size:160;not null" json:"name"`
	ScanType      string    `gorm:"size:64;not null;index" json:"scan_type"` // Nmap, OpenVAS, CSV, JSON
	Target        string    `gorm:"size:255" json:"target"`
	Status        string    `gorm:"size:32;not null;default:Completed" json:"status"` // Completed, Failed, Unavailable
	FindingsCount int       `gorm:"default:0" json:"findings_count"`
	ImportedBy    string    `gorm:"size:64" json:"imported_by"`
	Summary       string    `gorm:"type:text" json:"summary"`
	CreatedAt     time.Time `json:"created_at"`
}

// Simulation represents a safe, authorised, synthetic security validation scenario.
type Simulation struct {
	ID                  uint       `gorm:"primaryKey" json:"id"`
	TestID              string     `gorm:"size:64;uniqueIndex;not null" json:"test_id"`
	Name                string     `gorm:"size:160;not null" json:"name"`
	ScenarioType        string     `gorm:"size:64;not null;index" json:"scenario_type"`
	AssetID             uint       `gorm:"not null;index" json:"asset_id"`
	Asset               *Asset     `gorm:"foreignKey:AssetID;constraint:OnUpdate:CASCADE,OnDelete:CASCADE;" json:"asset,omitempty"`
	AuthorisedConfirmed bool       `gorm:"not null;default:false" json:"authorised_confirmed"`
	ConfirmedBy         string     `gorm:"size:64" json:"confirmed_by"`
	Status              string     `gorm:"size:32;not null;default:Pending;index" json:"status"` // Pending, Completed, Blocked
	ExecutionSummary    string     `gorm:"type:text" json:"execution_summary"`
	IsSimulated         bool       `gorm:"not null;default:true" json:"is_simulated"`
	ExecutedAt          *time.Time `json:"executed_at"`
	CreatedAt           time.Time  `json:"created_at"`
	UpdatedAt           time.Time  `json:"updated_at"`
}

// SecurityEvent represents either a synthetic simulation event or an imported SIEM/telemetry sample event.
type SecurityEvent struct {
	ID           uint      `gorm:"primaryKey" json:"id"`
	TestID       string    `gorm:"size:64;index" json:"test_id"`
	Source       string    `gorm:"size:32;not null;index" json:"source"` // Simulation, Imported
	EventType    string    `gorm:"size:128;not null;index" json:"event_type"`
	Severity     string    `gorm:"size:32;not null;default:Medium" json:"severity"`
	AssetID      *uint     `gorm:"index" json:"asset_id"`
	AssetLabel   string    `gorm:"size:255" json:"asset_label"`
	Message      string    `gorm:"type:text" json:"message"`
	Timestamp    time.Time `gorm:"index" json:"timestamp"`
	RawPayload   string    `gorm:"type:text" json:"raw_payload"`
	SimulationID *uint     `gorm:"index" json:"simulation_id"`
	CreatedAt    time.Time `json:"created_at"`
}

// DetectionResult tracks whether a simulated test ID was matched by an imported security event.
type DetectionResult struct {
	ID                    uint        `gorm:"primaryKey" json:"id"`
	SimulationID          uint        `gorm:"not null;index" json:"simulation_id"`
	Simulation            *Simulation `gorm:"foreignKey:SimulationID;constraint:OnUpdate:CASCADE,OnDelete:CASCADE;" json:"simulation,omitempty"`
	TestID                string      `gorm:"size:64;not null;index" json:"test_id"`
	ScenarioName          string      `gorm:"size:160;not null" json:"scenario_name"`
	ExpectedEventType     string      `gorm:"size:128" json:"expected_event_type"`
	Detected              bool        `gorm:"not null;default:false;index" json:"detected"`
	Status                string      `gorm:"size:32;not null;default:Missed;index" json:"status"` // Detected, Missed
	MatchedEventID        *uint       `gorm:"index" json:"matched_event_id"`
	SimulationTimestamp   time.Time   `json:"simulation_timestamp"`
	DetectionTimestamp    *time.Time  `json:"detection_timestamp"`
	DetectionDelaySeconds *float64    `json:"detection_delay_seconds"`
	ImportBatchName       string      `gorm:"size:160" json:"import_batch_name"`
	Notes                 string      `gorm:"type:text" json:"notes"`
	CreatedAt             time.Time   `json:"created_at"`
	UpdatedAt             time.Time   `json:"updated_at"`
}

// RemediationTask tracks assignment and lifecycle of vulnerability remediation.
type RemediationTask struct {
	ID              uint           `gorm:"primaryKey" json:"id"`
	Title           string         `gorm:"size:255;not null" json:"title"`
	Description     string         `gorm:"type:text" json:"description"`
	VulnerabilityID *uint          `gorm:"index" json:"vulnerability_id"`
	Vulnerability   *Vulnerability `gorm:"foreignKey:VulnerabilityID;constraint:OnUpdate:CASCADE,OnDelete:SET NULL;" json:"vulnerability,omitempty"`
	AssetID         *uint          `gorm:"index" json:"asset_id"`
	Asset           *Asset         `gorm:"foreignKey:AssetID;constraint:OnUpdate:CASCADE,OnDelete:SET NULL;" json:"asset,omitempty"`
	AssignedTo      string         `gorm:"size:128;not null" json:"assigned_to"`
	DueDate         *time.Time     `gorm:"index" json:"due_date"`
	Status          string         `gorm:"size:32;not null;default:Open;index" json:"status"` // Open, In Progress, Resolved, Accepted Risk
	Priority        string         `gorm:"size:32;not null;default:High" json:"priority"`
	Notes           string         `gorm:"type:text" json:"notes"`
	CompletedAt     *time.Time     `json:"completed_at"`
	CreatedAt       time.Time      `json:"created_at"`
	UpdatedAt       time.Time      `json:"updated_at"`
}

// Report stores metadata for generated PDF/CSV security reports.
type Report struct {
	ID              uint      `gorm:"primaryKey" json:"id"`
	Title           string    `gorm:"size:255;not null" json:"title"`
	ReportType      string    `gorm:"size:64;not null;index" json:"report_type"`
	Format          string    `gorm:"size:16;not null" json:"format"` // PDF, CSV
	GeneratedByID   uint      `gorm:"index" json:"generated_by_id"`
	GeneratedByName string    `gorm:"size:128" json:"generated_by_name"`
	FileName        string    `gorm:"size:255;not null" json:"file_name"`
	FilePath        string    `gorm:"size:512;not null" json:"-"`
	SummaryJSON     string    `gorm:"type:text" json:"summary_json"`
	CreatedAt       time.Time `json:"created_at"`
}

// AuditLog records security-sensitive actions across the platform.
type AuditLog struct {
	ID         uint      `gorm:"primaryKey" json:"id"`
	UserID     *uint     `gorm:"index" json:"user_id"`
	Username   string    `gorm:"size:64;index" json:"username"`
	Action     string    `gorm:"size:64;not null;index" json:"action"`
	Resource   string    `gorm:"size:64;not null;index" json:"resource"`
	ResourceID string    `gorm:"size:64" json:"resource_id"`
	Details    string    `gorm:"type:text" json:"details"`
	Result     string    `gorm:"size:32;not null;default:Success;index" json:"result"` // Success, Failure, Denied
	IPAddress  string    `gorm:"size:64" json:"ip_address"`
	CreatedAt  time.Time `gorm:"index" json:"created_at"`
}

// PlatformSetting stores configurable CyberGuard X platform settings.
type PlatformSetting struct {
	ID          uint      `gorm:"primaryKey" json:"id"`
	Key         string    `gorm:"size:64;uniqueIndex;not null" json:"key"`
	Value       string    `gorm:"type:text;not null" json:"value"`
	Description string    `gorm:"size:255" json:"description"`
	UpdatedAt   time.Time `json:"updated_at"`
}
