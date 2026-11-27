package handlers

import (
	"fmt"
	"net/http"
	"strings"

	"cyberguard-x/internal/models"
	"cyberguard-x/internal/services"

	"github.com/gin-gonic/gin"
)

var validAssetTypes = map[string]bool{
	"Server":          true,
	"Workstation":     true,
	"Network Device":  true,
	"Database":        true,
	"Web Application": true,
	"Cloud Asset":     true,
}

var validCriticality = map[string]bool{
	"Critical": true,
	"High":     true,
	"Medium":   true,
	"Low":      true,
}

type assetInput struct {
	Name                string `json:"name" binding:"required,min=2,max=128"`
	IPOrHostname        string `json:"ip_or_hostname" binding:"required"`
	AssetType           string `json:"asset_type" binding:"required"`
	OperatingSystem     string `json:"operating_system"`
	Environment         string `json:"environment"`
	Owner               string `json:"owner"`
	BusinessCriticality string `json:"business_criticality" binding:"required"`
	IsAuthorisedLab     bool   `json:"is_authorised_lab"`
	Description         string `json:"description"`
}

// ListAssets returns paginated, filtered, and sorted assets.
func (h *Handler) ListAssets(c *gin.Context) {
	allowedSorts := map[string]string{
		"id":                   "id",
		"name":                 "name",
		"asset_type":           "asset_type",
		"business_criticality": "business_criticality",
		"created_at":           "created_at",
	}
	pg := parsePagination(c, "created_at", allowedSorts)

	query := h.DB.Model(&models.Asset{})
	if search := strings.TrimSpace(c.Query("search")); search != "" {
		like := "%" + search + "%"
		query = query.Where("name LIKE ? OR ip_or_hostname LIKE ? OR owner LIKE ? OR operating_system LIKE ?", like, like, like, like)
	}
	if assetType := strings.TrimSpace(c.Query("asset_type")); assetType != "" {
		query = query.Where("asset_type = ?", assetType)
	}
	if crit := strings.TrimSpace(c.Query("criticality")); crit != "" {
		query = query.Where("business_criticality = ?", crit)
	}
	if env := strings.TrimSpace(c.Query("environment")); env != "" {
		query = query.Where("environment = ?", env)
	}
	if lab := strings.TrimSpace(c.Query("is_authorised_lab")); lab == "true" {
		query = query.Where("is_authorised_lab = ?", true)
	}

	var total int64
	query.Count(&total)

	var assets []models.Asset
	if err := query.Order(pg.SortBy + " " + pg.Order).Limit(pg.Limit).Offset(pg.Offset).Find(&assets).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to fetch assets"})
		return
	}

	// Attach vulnerability counts per asset
	type vulnCountRow struct {
		AssetID uint
		Total   int64
	}
	var counts []vulnCountRow
	h.DB.Model(&models.Vulnerability{}).Select("asset_id, count(*) as total").Group("asset_id").Scan(&counts)
	countMap := make(map[uint]int64, len(counts))
	for _, r := range counts {
		countMap[r.AssetID] = r.Total
	}

	type assetWithCount struct {
		models.Asset
		VulnerabilityCount int64 `json:"vulnerability_count"`
	}
	enriched := make([]assetWithCount, 0, len(assets))
	for _, a := range assets {
		enriched = append(enriched, assetWithCount{
			Asset:              a,
			VulnerabilityCount: countMap[a.ID],
		})
	}

	c.JSON(http.StatusOK, gin.H{
		"data":  enriched,
		"total": total,
		"page":  pg.Page,
		"limit": pg.Limit,
	})
}

// CreateAsset validates and stores a new asset in the inventory.
func (h *Handler) CreateAsset(c *gin.Context) {
	var req assetInput
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid asset payload: " + err.Error()})
		return
	}
	if !validateAssetInput(&req, c) {
		return
	}

	env := strings.TrimSpace(req.Environment)
	if env == "" {
		env = "Production"
	}

	asset := models.Asset{
		Name:                strings.TrimSpace(req.Name),
		IPOrHostname:        strings.TrimSpace(req.IPOrHostname),
		AssetType:           req.AssetType,
		OperatingSystem:     strings.TrimSpace(req.OperatingSystem),
		Environment:         env,
		Owner:               strings.TrimSpace(req.Owner),
		BusinessCriticality: req.BusinessCriticality,
		IsAuthorisedLab:     req.IsAuthorisedLab,
		Description:         strings.TrimSpace(req.Description),
	}

	if err := h.DB.Create(&asset).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to create asset"})
		return
	}

	uid, uname, _ := currentUser(c)
	services.RecordAudit(h.DB, c, &uid, uname, "ASSET_CREATE", "Asset", fmt.Sprintf("%d", asset.ID), "Created asset "+asset.Name+" ("+asset.IPOrHostname+")", "Success")
	c.JSON(http.StatusCreated, gin.H{"data": asset})
}

// GetAsset returns detailed asset info along with vulnerabilities and risk score.
func (h *Handler) GetAsset(c *gin.Context) {
	var asset models.Asset
	if err := h.DB.First(&asset, c.Param("id")).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Asset not found"})
		return
	}
	var vulns []models.Vulnerability
	h.DB.Where("asset_id = ?", asset.ID).Order("detection_date desc").Find(&vulns)

	weights := services.LoadRiskWeights(h.DB)
	risk := services.CalculateAssetRisk(asset, vulns, weights)

	c.JSON(http.StatusOK, gin.H{
		"data":            asset,
		"vulnerabilities": vulns,
		"risk_summary":    risk,
	})
}

// UpdateAsset updates an existing asset record.
func (h *Handler) UpdateAsset(c *gin.Context) {
	var asset models.Asset
	if err := h.DB.First(&asset, c.Param("id")).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Asset not found"})
		return
	}

	var req assetInput
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid asset payload: " + err.Error()})
		return
	}
	if !validateAssetInput(&req, c) {
		return
	}

	asset.Name = strings.TrimSpace(req.Name)
	asset.IPOrHostname = strings.TrimSpace(req.IPOrHostname)
	asset.AssetType = req.AssetType
	asset.OperatingSystem = strings.TrimSpace(req.OperatingSystem)
	if strings.TrimSpace(req.Environment) != "" {
		asset.Environment = strings.TrimSpace(req.Environment)
	}
	asset.Owner = strings.TrimSpace(req.Owner)
	asset.BusinessCriticality = req.BusinessCriticality
	asset.IsAuthorisedLab = req.IsAuthorisedLab
	asset.Description = strings.TrimSpace(req.Description)

	if err := h.DB.Save(&asset).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to update asset"})
		return
	}

	uid, uname, _ := currentUser(c)
	services.RecordAudit(h.DB, c, &uid, uname, "ASSET_UPDATE", "Asset", fmt.Sprintf("%d", asset.ID), "Updated asset "+asset.Name, "Success")
	c.JSON(http.StatusOK, gin.H{"data": asset})
}

// DeleteAsset removes an asset from inventory.
func (h *Handler) DeleteAsset(c *gin.Context) {
	var asset models.Asset
	if err := h.DB.First(&asset, c.Param("id")).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Asset not found"})
		return
	}

	if err := h.DB.Delete(&asset).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to delete asset"})
		return
	}

	uid, uname, _ := currentUser(c)
	services.RecordAudit(h.DB, c, &uid, uname, "ASSET_DELETE", "Asset", fmt.Sprintf("%d", asset.ID), "Deleted asset "+asset.Name, "Success")
	c.JSON(http.StatusOK, gin.H{"message": "Asset deleted successfully"})
}

func validateAssetInput(req *assetInput, c *gin.Context) bool {
	if !services.ValidateIPOrHostname(req.IPOrHostname) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid IP address or hostname format"})
		return false
	}
	if !validAssetTypes[req.AssetType] {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Asset type must be Server, Workstation, Network Device, Database, Web Application, or Cloud Asset"})
		return false
	}
	if !validCriticality[req.BusinessCriticality] {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Business criticality must be Critical, High, Medium, or Low"})
		return false
	}
	if req.IsAuthorisedLab && services.IsPublicIPOrExternalTarget(req.IPOrHostname) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Public IP addresses or external domains cannot be marked as authorised lab assets"})
		return false
	}
	return true
}
