package migrations

import (
	"cyberguard-x/internal/models"

	"gorm.io/gorm"
)

// Run executes GORM AutoMigrate for all CyberGuard X models and ensures foreign keys are enabled in SQLite.
func Run(db *gorm.DB) error {
	// Enable SQLite foreign key enforcement
	db.Exec("PRAGMA foreign_keys = ON;")

	return db.AutoMigrate(
		&models.User{},
		&models.Asset{},
		&models.Vulnerability{},
		&models.Scan{},
		&models.Simulation{},
		&models.SecurityEvent{},
		&models.DetectionResult{},
		&models.RemediationTask{},
		&models.Report{},
		&models.AuditLog{},
		&models.PlatformSetting{},
	)
}
