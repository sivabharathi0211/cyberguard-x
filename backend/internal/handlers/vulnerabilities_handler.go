package handlers

import (
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"cyberguard-x/internal/imports"
	"cyberguard-x/internal/models"
	"cyberguard-x/internal/services"

	"github.com/gin-gonic/gin"
)

var validVulnStatuses = map[string]bool{
	"Open":          true,
	"In Progress":   true,
	"Resolved":      true,
	"Accepted Risk": true,
}

type vulnerabilityInput struct {
	Title                     string   `json:"title" binding:"required,min=3,max=255"`
	CVEID                     string   `json:"cve_id"`
	Description               string   `json:"description"`
	AssetID                   uint     `json:"asset_id" binding:"required"`
	CVSSScore                 *float64 `json:"cvss_score"` // nil = missing/unrated; 0.0 = explicit zero
	Severity                  string   `json:"severity"`
	DetectionDate             string   `json:"detection_date"`
	RemediationRecommendation string   `json:"remediation_recommendation"`
	Status                    string   `json:"status"`
}

// ListVulnerabilities returns paginated, searchable, filterable vulnerabilities.
func (h *Handler) ListVulnerabilities(c *gin.Context) {
	allowedSorts := map[string]string{
		"id":             "id",
		"title":          "title",
		"cvss_score":     "cvss_score",
		"severity":       "severity",
		"status":         "status",
		"detection_date": "detection_date",
	}
	pg := parsePagination(c, "detection_date", allowedSorts)

	query := h.DB.Model(&models.Vulnerability{}).Preload("Asset")
	if search := strings.TrimSpace(c.Query("search")); search != "" {
		like := "%" + search + "%"
		query = query.Where("title LIKE ? OR cve_id LIKE ? OR description LIKE ?", like, like, like)
	}
	if sev := strings.TrimSpace(c.Query("severity")); sev != "" {
		query = query.Where("severity = ?", sev)
	}
	if status := strings.TrimSpace(c.Query("status")); status != "" {
		query = query.Where("status = ?", status)
	}
	if assetID := strings.TrimSpace(c.Query("asset_id")); assetID != "" {
		query = query.Where("asset_id = ?", assetID)
	}
	if source := strings.TrimSpace(c.Query("source")); source != "" {
		query = query.Where("source = ?", source)
	}

	var total int64
	query.Count(&total)

	var vulns []models.Vulnerability
	if err := query.Order(pg.SortBy + " " + pg.Order).Limit(pg.Limit).Offset(pg.Offset).Find(&vulns).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to fetch vulnerabilities"})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"data":  vulns,
		"total": total,
		"page":  pg.Page,
		"limit": pg.Limit,
	})
}

// CreateVulnerability creates a manual vulnerability finding, deriving severity from CVSS when present.
func (h *Handler) CreateVulnerability(c *gin.Context) {
	var req vulnerabilityInput
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid vulnerability payload: " + err.Error()})
		return
	}

	var asset models.Asset
	if err := h.DB.First(&asset, req.AssetID).Error; err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Referenced asset does not exist"})
		return
	}

	sev, ok := services.SeverityFromCVSS(req.CVSSScore, req.Severity)
	if !ok {
		c.JSON(http.StatusBadRequest, gin.H{"error": "CVSS score must be between 0.0 and 10.0"})
		return
	}

	status := strings.TrimSpace(req.Status)
	if status == "" {
		status = "Open"
	}
	if !validVulnStatuses[status] {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid status; must be Open, In Progress, Resolved, or Accepted Risk"})
		return
	}

	detDate := time.Now().UTC()
	if strings.TrimSpace(req.DetectionDate) != "" {
		if parsed, err := time.Parse("2006-01-02", strings.TrimSpace(req.DetectionDate)); err == nil {
			detDate = parsed.UTC()
		} else if parsedRFC, err2 := time.Parse(time.RFC3339, strings.TrimSpace(req.DetectionDate)); err2 == nil {
			detDate = parsedRFC.UTC()
		}
	}

	vuln := models.Vulnerability{
		Title:                     strings.TrimSpace(req.Title),
		CVEID:                     strings.TrimSpace(req.CVEID),
		Description:               strings.TrimSpace(req.Description),
		AssetID:                   req.AssetID,
		CVSSScore:                 req.CVSSScore,
		Severity:                  sev,
		DetectionDate:             detDate,
		RemediationRecommendation: strings.TrimSpace(req.RemediationRecommendation),
		Status:                    status,
		Source:                    "Manual",
	}

	if err := h.DB.Create(&vuln).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to save vulnerability"})
		return
	}
	h.DB.Preload("Asset").First(&vuln, vuln.ID)

	uid, uname, _ := currentUser(c)
	services.RecordAudit(h.DB, c, &uid, uname, "VULN_CREATE", "Vulnerability", fmt.Sprintf("%d", vuln.ID), "Added vulnerability "+vuln.Title, "Success")
	c.JSON(http.StatusCreated, gin.H{"data": vuln})
}

// GetVulnerability retrieves a single vulnerability with asset metadata.
func (h *Handler) GetVulnerability(c *gin.Context) {
	var vuln models.Vulnerability
	if err := h.DB.Preload("Asset").First(&vuln, c.Param("id")).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Vulnerability not found"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"data": vuln})
}

// UpdateVulnerability updates vulnerability details, CVSS/severity, or remediation status.
func (h *Handler) UpdateVulnerability(c *gin.Context) {
	var vuln models.Vulnerability
	if err := h.DB.First(&vuln, c.Param("id")).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Vulnerability not found"})
		return
	}

	var req vulnerabilityInput
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid vulnerability payload: " + err.Error()})
		return
	}

	var asset models.Asset
	if err := h.DB.First(&asset, req.AssetID).Error; err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Referenced asset does not exist"})
		return
	}

	sev, ok := services.SeverityFromCVSS(req.CVSSScore, req.Severity)
	if !ok {
		c.JSON(http.StatusBadRequest, gin.H{"error": "CVSS score must be between 0.0 and 10.0"})
		return
	}

	status := strings.TrimSpace(req.Status)
	if status == "" {
		status = vuln.Status
	}
	if !validVulnStatuses[status] {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid status"})
		return
	}

	vuln.Title = strings.TrimSpace(req.Title)
	vuln.CVEID = strings.TrimSpace(req.CVEID)
	vuln.Description = strings.TrimSpace(req.Description)
	vuln.AssetID = req.AssetID
	vuln.CVSSScore = req.CVSSScore
	vuln.Severity = sev
	vuln.RemediationRecommendation = strings.TrimSpace(req.RemediationRecommendation)
	vuln.Status = status

	if err := h.DB.Save(&vuln).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to update vulnerability"})
		return
	}
	h.DB.Preload("Asset").First(&vuln, vuln.ID)

	uid, uname, _ := currentUser(c)
	services.RecordAudit(h.DB, c, &uid, uname, "VULN_UPDATE", "Vulnerability", fmt.Sprintf("%d", vuln.ID), "Updated vulnerability "+vuln.Title+" (status: "+vuln.Status+")", "Success")
	c.JSON(http.StatusOK, gin.H{"data": vuln})
}

// DeleteVulnerability removes a vulnerability record.
func (h *Handler) DeleteVulnerability(c *gin.Context) {
	var vuln models.Vulnerability
	if err := h.DB.First(&vuln, c.Param("id")).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Vulnerability not found"})
		return
	}
	if err := h.DB.Delete(&vuln).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to delete vulnerability"})
		return
	}
	uid, uname, _ := currentUser(c)
	services.RecordAudit(h.DB, c, &uid, uname, "VULN_DELETE", "Vulnerability", fmt.Sprintf("%d", vuln.ID), "Deleted vulnerability "+vuln.Title, "Success")
	c.JSON(http.StatusOK, gin.H{"message": "Vulnerability deleted successfully"})
}

// ImportVulnerabilities imports findings from CSV, JSON, or Greenbone/OpenVAS XML files.
func (h *Handler) ImportVulnerabilities(c *gin.Context) {
	fileHeader, err := c.FormFile("file")
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Multipart form 'file' (CSV, JSON, or OpenVAS XML) is required"})
		return
	}
	if fileHeader.Size > h.Config.MaxUploadBytes {
		c.JSON(http.StatusRequestEntityTooLarge, gin.H{"error": "File exceeds maximum allowed upload size"})
		return
	}

	f, err := fileHeader.Open()
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Failed to open uploaded file"})
		return
	}
	defer f.Close()

	ext := strings.ToLower(filepath.Ext(fileHeader.Filename))
	formatHint := strings.ToLower(strings.TrimSpace(c.PostForm("format")))

	var parsed []imports.ParsedVulnerability
	sourceLabel := "CSV"
	switch {
	case ext == ".xml" || formatHint == "openvas":
		sourceLabel = "OpenVAS"
		parsed, err = imports.ParseOpenVASXML(f)
	case ext == ".json" || formatHint == "json":
		sourceLabel = "JSON"
		parsed, err = imports.ParseVulnerabilitiesJSON(f)
	case ext == ".csv" || formatHint == "csv":
		sourceLabel = "CSV"
		parsed, err = imports.ParseVulnerabilitiesCSV(f)
	default:
		c.JSON(http.StatusBadRequest, gin.H{"error": "Unsupported file extension; upload .csv, .json, or OpenVAS .xml"})
		return
	}
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	_, uname, _ := currentUser(c)
	scan := models.Scan{
		Name:          fmt.Sprintf("%s Import: %s", sourceLabel, filepath.Base(fileHeader.Filename)),
		ScanType:      sourceLabel,
		Target:        "Imported Report",
		Status:        "Completed",
		FindingsCount: len(parsed),
		ImportedBy:    uname,
		Summary:       fmt.Sprintf("Imported %d findings from %s", len(parsed), filepath.Base(fileHeader.Filename)),
	}
	h.DB.Create(&scan)

	var defaultAsset models.Asset
	hasDefault := h.DB.Order("id asc").First(&defaultAsset).Error == nil

	importedCount := 0
	for _, item := range parsed {
		assetID := uint(0)
		if item.AssetTarget != "" {
			var matched models.Asset
			if err := h.DB.Where("LOWER(ip_or_hostname) = LOWER(?) OR LOWER(name) = LOWER(?)", item.AssetTarget, item.AssetTarget).First(&matched).Error; err == nil {
				assetID = matched.ID
			} else if services.ValidateIPOrHostname(item.AssetTarget) {
				assetName := item.AssetName
				if assetName == "" {
					assetName = "imported-" + item.AssetTarget
				}
				newAsset := models.Asset{
					Name:                assetName,
					IPOrHostname:        item.AssetTarget,
					AssetType:           "Server",
					Environment:         "Imported",
					BusinessCriticality: "Medium",
					Description:         "Auto-created during " + sourceLabel + " vulnerability import.",
				}
				if err := h.DB.Create(&newAsset).Error; err == nil {
					assetID = newAsset.ID
				}
			}
		}
		if assetID == 0 && hasDefault {
			assetID = defaultAsset.ID
		}
		if assetID == 0 {
			continue
		}

		sev, ok := services.SeverityFromCVSS(item.CVSSScore, item.Severity)
		if !ok {
			sev = "Unknown"
		}
		scanIDCopy := scan.ID
		v := models.Vulnerability{
			Title:                     item.Title,
			CVEID:                     item.CVEID,
			Description:               item.Description,
			AssetID:                   assetID,
			CVSSScore:                 item.CVSSScore,
			Severity:                  sev,
			DetectionDate:             item.DetectionDate,
			RemediationRecommendation: item.RemediationRecommendation,
			Status:                    "Open",
			Source:                    sourceLabel,
			ScanID:                    &scanIDCopy,
		}
		if err := h.DB.Create(&v).Error; err == nil {
			importedCount++
		}
	}

	scan.FindingsCount = importedCount
	_ = h.DB.Save(&scan).Error

	uid, _, _ := currentUser(c)
	services.RecordAudit(h.DB, c, &uid, uname, "VULN_IMPORT", "Scan", fmt.Sprintf("%d", scan.ID), fmt.Sprintf("Imported %d vulnerabilities via %s (%s)", importedCount, sourceLabel, filepath.Base(fileHeader.Filename)), "Success")

	c.JSON(http.StatusCreated, gin.H{
		"message":        fmt.Sprintf("Successfully imported %d vulnerabilities", importedCount),
		"imported_count": importedCount,
		"scan":           scan,
	})
}
