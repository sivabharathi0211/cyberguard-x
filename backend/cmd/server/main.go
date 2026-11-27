package main

import (
	"log"
	"net/http"
	"os"

	"cyberguard-x/config"
	"cyberguard-x/internal/handlers"
	"cyberguard-x/internal/middleware"
	"cyberguard-x/migrations"

	"github.com/gin-contrib/cors"
	"github.com/gin-gonic/gin"
	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// SetupRouter initializes the Gin engine, middleware, and all REST API routes.
func SetupRouter(db *gorm.DB, cfg *config.Config) *gin.Engine {
	if cfg.AppEnv == "production" {
		gin.SetMode(gin.ReleaseMode)
	}

	r := gin.New()
	r.Use(gin.Logger(), gin.Recovery())
	r.Use(middleware.MaxBodySize(cfg.MaxUploadBytes))

	r.Use(cors.New(cors.Config{
		AllowOrigins:     cfg.AllowedOrigins,
		AllowMethods:     []string{"GET", "POST", "PUT", "DELETE", "OPTIONS"},
		AllowHeaders:     []string{"Origin", "Content-Type", "Authorization", "Accept"},
		ExposeHeaders:    []string{"Content-Disposition"},
		AllowCredentials: true,
	}))

	h := handlers.NewHandler(db, cfg)

	r.GET("/api/health", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"status": "ok", "service": "CYBERGUARD X API"})
	})

	// Public auth login
	r.POST("/api/auth/login", h.Login)

	// Protected API group
	api := r.Group("/api")
	api.Use(middleware.AuthRequired(cfg.JWTSecret))
	{
		// Auth & Profile
		api.POST("/auth/logout", h.Logout)
		api.GET("/auth/me", h.Me)
		api.POST("/auth/change-password", h.ChangePassword)

		// User management (Admin only)
		api.GET("/users", middleware.RequireRoles("Admin"), h.ListUsers)
		api.POST("/users", middleware.RequireRoles("Admin"), h.CreateUser)

		// Dashboard
		api.GET("/dashboard", h.GetDashboard)

		// Assets
		api.GET("/assets", h.ListAssets)
		api.GET("/assets/:id", h.GetAsset)
		api.POST("/assets", middleware.RequireRoles("Admin", "Security Analyst"), h.CreateAsset)
		api.PUT("/assets/:id", middleware.RequireRoles("Admin", "Security Analyst"), h.UpdateAsset)
		api.DELETE("/assets/:id", middleware.RequireRoles("Admin", "Security Analyst"), h.DeleteAsset)

		// Vulnerabilities
		api.GET("/vulnerabilities", h.ListVulnerabilities)
		api.GET("/vulnerabilities/:id", h.GetVulnerability)
		api.POST("/vulnerabilities", middleware.RequireRoles("Admin", "Security Analyst"), h.CreateVulnerability)
		api.PUT("/vulnerabilities/:id", middleware.RequireRoles("Admin", "Security Analyst"), h.UpdateVulnerability)
		api.DELETE("/vulnerabilities/:id", middleware.RequireRoles("Admin", "Security Analyst"), h.DeleteVulnerability)
		api.POST("/vulnerabilities/import", middleware.RequireRoles("Admin", "Security Analyst"), h.ImportVulnerabilities)

		// Scans
		api.GET("/scans", h.ListScans)
		api.POST("/scans/import", middleware.RequireRoles("Admin", "Security Analyst"), h.ImportOrRunScan)

		// Safe Authorised Simulations
		api.GET("/simulations", h.ListSimulations)
		api.POST("/simulations", middleware.RequireRoles("Admin", "Security Analyst"), h.CreateSimulation)
		api.POST("/simulations/:id/run", middleware.RequireRoles("Admin", "Security Analyst"), h.RunSimulation)

		// Detection Validation
		api.GET("/detections", h.ListDetections)
		api.POST("/detections/import", middleware.RequireRoles("Admin", "Security Analyst"), h.ImportDetectionEvents)
		api.GET("/detections/analytics", h.GetDetectionAnalytics)

		// Risk Analytics
		api.GET("/analytics", h.GetRiskAnalytics)

		// Remediation Management
		api.GET("/remediation", h.ListRemediationTasks)
		api.POST("/remediation", middleware.RequireRoles("Admin", "Security Analyst"), h.CreateRemediationTask)
		api.PUT("/remediation/:id", middleware.RequireRoles("Admin", "Security Analyst"), h.UpdateRemediationTask)

		// Reports
		api.GET("/reports", h.ListReports)
		api.POST("/reports/generate", middleware.RequireRoles("Admin", "Security Analyst"), h.GenerateReport)
		api.GET("/reports/:id/download", h.DownloadReport)

		// Audit Logs & Settings
		api.GET("/audit-logs", h.ListAuditLogs)
		api.GET("/settings", h.GetSettings)
		api.PUT("/settings", middleware.RequireRoles("Admin"), h.UpdateSettings)
	}

	return r
}

func main() {
	cfg := config.Load()

	if err := os.MkdirAll(cfg.UploadDir, 0o755); err != nil {
		log.Fatalf("failed to create upload directory: %v", err)
	}

	db, err := gorm.Open(sqlite.Open(cfg.DBPath), &gorm.Config{
		Logger: logger.Default.LogMode(logger.Warn),
	})
	if err != nil {
		log.Fatalf("failed to connect to SQLite database: %v", err)
	}

	if err := migrations.Run(db); err != nil {
		log.Fatalf("database migration failed: %v", err)
	}
	if err := migrations.Seed(db); err != nil {
		log.Fatalf("database seeding failed: %v", err)
	}

	router := SetupRouter(db, cfg)
	addr := ":" + cfg.Port
	log.Printf("CYBERGUARD X backend listening on http://localhost%s", addr)
	if err := router.Run(addr); err != nil {
		log.Fatalf("server exited with error: %v", err)
	}
}
