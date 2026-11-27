package handlers_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"cyberguard-x/config"
	"cyberguard-x/internal/auth"
	"cyberguard-x/internal/handlers"
	"cyberguard-x/internal/middleware"
	"cyberguard-x/internal/models"
	"cyberguard-x/migrations"

	"github.com/gin-gonic/gin"
	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func setupTestEnv(t *testing.T) (*gin.Engine, *gorm.DB, string, string) {
	t.Helper()
	gin.SetMode(gin.TestMode)

	tempDir := t.TempDir()
	dbPath := filepath.Join(tempDir, "test.db")
	db, err := gorm.Open(sqlite.Open(dbPath), &gorm.Config{
		Logger: logger.Default.LogMode(logger.Silent),
	})
	if err != nil {
		t.Fatalf("failed to open test db: %v", err)
	}
	t.Cleanup(func() {
		if sqlDB, err := db.DB(); err == nil {
			_ = sqlDB.Close()
		}
	})
	if err := migrations.Run(db); err != nil {
		t.Fatalf("failed migrations: %v", err)
	}
	if err := migrations.Seed(db); err != nil {
		t.Fatalf("failed seed: %v", err)
	}

	cfg := &config.Config{
		Port:           "8080",
		AppEnv:         "test",
		DBPath:         dbPath,
		JWTSecret:      "test-secret-key-for-unit-tests",
		JWTExpiryHours: 24,
		AllowedOrigins: []string{"http://localhost:5173"},
		UploadDir:      filepath.Join(tempDir, "uploads"),
		MaxUploadBytes: 10 << 20,
		NmapEnabled:    false,
	}
	_ = os.MkdirAll(cfg.UploadDir, 0o755)

	r := gin.New()
	h := handlers.NewHandler(db, cfg)
	r.POST("/api/auth/login", h.Login)
	api := r.Group("/api")
	api.Use(middleware.AuthRequired(cfg.JWTSecret))
	{
		api.POST("/auth/logout", h.Logout)
		api.GET("/auth/me", h.Me)
		api.GET("/dashboard", h.GetDashboard)
		api.GET("/assets", h.ListAssets)
		api.POST("/assets", middleware.RequireRoles("Admin", "Security Analyst"), h.CreateAsset)
		api.GET("/assets/:id", h.GetAsset)
		api.PUT("/assets/:id", middleware.RequireRoles("Admin", "Security Analyst"), h.UpdateAsset)
		api.DELETE("/assets/:id", middleware.RequireRoles("Admin", "Security Analyst"), h.DeleteAsset)
		api.GET("/vulnerabilities", h.ListVulnerabilities)
		api.POST("/vulnerabilities", middleware.RequireRoles("Admin", "Security Analyst"), h.CreateVulnerability)
		api.PUT("/vulnerabilities/:id", middleware.RequireRoles("Admin", "Security Analyst"), h.UpdateVulnerability)
		api.POST("/vulnerabilities/import", middleware.RequireRoles("Admin", "Security Analyst"), h.ImportVulnerabilities)
		api.GET("/simulations", h.ListSimulations)
		api.POST("/simulations", middleware.RequireRoles("Admin", "Security Analyst"), h.CreateSimulation)
		api.POST("/simulations/:id/run", middleware.RequireRoles("Admin", "Security Analyst"), h.RunSimulation)
		api.GET("/detections", h.ListDetections)
		api.POST("/detections/import", middleware.RequireRoles("Admin", "Security Analyst"), h.ImportDetectionEvents)
		api.GET("/detections/analytics", h.GetDetectionAnalytics)
		api.GET("/analytics", h.GetRiskAnalytics)
		api.GET("/remediation", h.ListRemediationTasks)
		api.POST("/remediation", middleware.RequireRoles("Admin", "Security Analyst"), h.CreateRemediationTask)
		api.PUT("/remediation/:id", middleware.RequireRoles("Admin", "Security Analyst"), h.UpdateRemediationTask)
		api.GET("/reports", h.ListReports)
		api.POST("/reports/generate", middleware.RequireRoles("Admin", "Security Analyst"), h.GenerateReport)
		api.GET("/reports/:id/download", h.DownloadReport)
		api.GET("/audit-logs", h.ListAuditLogs)
	}

	var admin models.User
	db.Where("username = ?", "admin").First(&admin)
	adminToken, _ := auth.GenerateToken(&admin, cfg.JWTSecret, 24)

	var viewer models.User
	db.Where("username = ?", "viewer").First(&viewer)
	viewerToken, _ := auth.GenerateToken(&viewer, cfg.JWTSecret, 24)

	return r, db, adminToken, viewerToken
}

func doJSON(r *gin.Engine, method, path, token string, body interface{}) *httptest.ResponseRecorder {
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	req := httptest.NewRequest(method, path, &buf)
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

func TestAuthLoginAndRBAC(t *testing.T) {
	r, _, _, viewerToken := setupTestEnv(t)

	// Protected route without token -> 401
	wUnauth := doJSON(r, "GET", "/api/dashboard", "", nil)
	if wUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", wUnauth.Code)
	}

	// Valid login
	wLogin := doJSON(r, "POST", "/api/auth/login", "", map[string]string{
		"username": "admin",
		"password": "CyberGuard@2026!",
	})
	if wLogin.Code != http.StatusOK {
		t.Fatalf("expected 200 login, got %d: %s", wLogin.Code, wLogin.Body.String())
	}

	// Invalid password -> 401
	wBad := doJSON(r, "POST", "/api/auth/login", "", map[string]string{
		"username": "admin",
		"password": "wrongpassword",
	})
	if wBad.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for wrong password, got %d", wBad.Code)
	}

	// Viewer cannot create assets -> 403
	wViewerPost := doJSON(r, "POST", "/api/assets", viewerToken, map[string]interface{}{
		"name":                 "test-host",
		"ip_or_hostname":       "10.0.0.50",
		"asset_type":           "Server",
		"business_criticality": "Low",
	})
	if wViewerPost.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for Viewer creating asset, got %d", wViewerPost.Code)
	}
}

func TestAssetCRUDAndValidation(t *testing.T) {
	r, _, adminToken, _ := setupTestEnv(t)

	// Invalid IP rejected
	wBad := doJSON(r, "POST", "/api/assets", adminToken, map[string]interface{}{
		"name":                 "bad-asset",
		"ip_or_hostname":       "bad host!!",
		"asset_type":           "Server",
		"business_criticality": "Medium",
	})
	if wBad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid IP/hostname, got %d", wBad.Code)
	}

	// Public IP cannot be authorised lab asset
	wPublicLab := doJSON(r, "POST", "/api/assets", adminToken, map[string]interface{}{
		"name":                 "public-lab",
		"ip_or_hostname":       "8.8.8.8",
		"asset_type":           "Server",
		"business_criticality": "Low",
		"is_authorised_lab":    true,
	})
	if wPublicLab.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when marking public IP as lab asset, got %d", wPublicLab.Code)
	}

	// Create valid asset
	wCreate := doJSON(r, "POST", "/api/assets", adminToken, map[string]interface{}{
		"name":                 "lab-siem-sensor",
		"ip_or_hostname":       "10.10.20.99",
		"asset_type":           "Server",
		"operating_system":     "Ubuntu 24.04",
		"environment":          "Lab",
		"owner":                "SecOps",
		"business_criticality": "High",
		"is_authorised_lab":    true,
	})
	if wCreate.Code != http.StatusCreated {
		t.Fatalf("expected 201 create asset, got %d: %s", wCreate.Code, wCreate.Body.String())
	}

	var createResp struct {
		Data models.Asset `json:"data"`
	}
	_ = json.Unmarshal(wCreate.Body.Bytes(), &createResp)
	id := createResp.Data.ID

	// Update asset
	wUpd := doJSON(r, "PUT", fmt.Sprintf("/api/assets/%d", id), adminToken, map[string]interface{}{
		"name":                 "lab-siem-sensor-updated",
		"ip_or_hostname":       "10.10.20.99",
		"asset_type":           "Server",
		"business_criticality": "Critical",
		"is_authorised_lab":    true,
	})
	if wUpd.Code != http.StatusOK {
		t.Fatalf("expected 200 update asset, got %d", wUpd.Code)
	}

	// Delete asset
	wDel := doJSON(r, "DELETE", fmt.Sprintf("/api/assets/%d", id), adminToken, nil)
	if wDel.Code != http.StatusOK {
		t.Fatalf("expected 200 delete asset, got %d", wDel.Code)
	}
}

func TestSimulationGuardrailsAndDetectionValidation(t *testing.T) {
	r, db, adminToken, _ := setupTestEnv(t)

	// Find a non-lab production asset (prod-core-db-01)
	var prodAsset models.Asset
	db.Where("is_authorised_lab = ?", false).First(&prodAsset)

	// Simulation on non-lab asset must be blocked
	wBlocked := doJSON(r, "POST", "/api/simulations", adminToken, map[string]interface{}{
		"name":                 "Unsafe Prod Sim",
		"scenario_type":        "Simulated port-scan event",
		"asset_id":             prodAsset.ID,
		"authorised_confirmed": true,
	})
	if wBlocked.Code != http.StatusForbidden {
		t.Fatalf("expected 403 blocking non-lab simulation, got %d", wBlocked.Code)
	}

	// Find authorised lab asset
	var labAsset models.Asset
	db.Where("is_authorised_lab = ?", true).First(&labAsset)

	// Create valid simulation
	wCreateSim := doJSON(r, "POST", "/api/simulations", adminToken, map[string]interface{}{
		"name":                 "Unit Test Synthetic Alert",
		"scenario_type":        "Simulated privilege escalation alert",
		"asset_id":             labAsset.ID,
		"authorised_confirmed": true,
	})
	if wCreateSim.Code != http.StatusCreated {
		t.Fatalf("expected 201 create simulation, got %d: %s", wCreateSim.Code, wCreateSim.Body.String())
	}

	var simResp struct {
		Data models.Simulation `json:"data"`
	}
	_ = json.Unmarshal(wCreateSim.Body.Bytes(), &simResp)

	// Execute simulation
	wRun := doJSON(r, "POST", fmt.Sprintf("/api/simulations/%d/run", simResp.Data.ID), adminToken, map[string]bool{
		"authorised_confirmed": true,
	})
	if wRun.Code != http.StatusOK {
		t.Fatalf("expected 200 run simulation, got %d: %s", wRun.Code, wRun.Body.String())
	}

	// Import matching detection event via JSON
	wDet := doJSON(r, "POST", "/api/detections/import", adminToken, map[string]interface{}{
		"batch_name": "unit-test-siem-batch",
		"events": []map[string]string{
			{
				"test_id":    simResp.Data.TestID,
				"event_type": "SIEM_PRIV_ESC_DETECTED",
				"severity":   "Critical",
				"asset":      labAsset.IPOrHostname,
				"message":    "SIEM correlation rule triggered",
				"timestamp":  time.Now().UTC().Add(12 * time.Second).Format(time.RFC3339),
			},
		},
	})
	if wDet.Code != http.StatusCreated {
		t.Fatalf("expected 201 detection import, got %d: %s", wDet.Code, wDet.Body.String())
	}
	var detResp struct {
		MatchedCount int `json:"matched_count"`
	}
	_ = json.Unmarshal(wDet.Body.Bytes(), &detResp)
	if detResp.MatchedCount != 1 {
		t.Fatalf("expected matched_count=1, got %d", detResp.MatchedCount)
	}
}

func TestVulnerabilityImportAndReportGeneration(t *testing.T) {
	r, _, adminToken, _ := setupTestEnv(t)

	// Multipart CSV import
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	part, _ := writer.CreateFormFile("file", "findings.csv")
	_, _ = part.Write([]byte("title,cve_id,ip_or_hostname,cvss_score,remediation\nTest Vuln,CVE-2025-0001,10.10.20.11,9.4,Apply patch"))
	_ = writer.Close()

	req := httptest.NewRequest("POST", "/api/vulnerabilities/import", &body)
	req.Header.Set("Content-Type", writer.FormDataContentType())
	req.Header.Set("Authorization", "Bearer "+adminToken)
	wImp := httptest.NewRecorder()
	r.ServeHTTP(wImp, req)
	if wImp.Code != http.StatusCreated {
		t.Fatalf("expected 201 CSV vuln import, got %d: %s", wImp.Code, wImp.Body.String())
	}

	// Generate PDF report and download
	for _, format := range []string{"PDF", "CSV"} {
		wGen := doJSON(r, "POST", "/api/reports/generate", adminToken, map[string]string{
			"report_type": "Executive Security Summary",
			"format":      format,
		})
		if wGen.Code != http.StatusCreated {
			t.Fatalf("expected 201 report generation for %s, got %d: %s", format, wGen.Code, wGen.Body.String())
		}
		var repResp struct {
			Data models.Report `json:"data"`
		}
		_ = json.Unmarshal(wGen.Body.Bytes(), &repResp)

		wDl := doJSON(r, "GET", fmt.Sprintf("/api/reports/%d/download", repResp.Data.ID), adminToken, nil)
		if wDl.Code != http.StatusOK || wDl.Body.Len() == 0 {
			t.Fatalf("expected non-empty download for %s report, got code=%d len=%d", format, wDl.Code, wDl.Body.Len())
		}
	}
}
