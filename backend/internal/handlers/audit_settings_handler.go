package handlers

import (
	"net/http"
	"os/exec"
	"strings"

	"cyberguard-x/internal/models"
	"cyberguard-x/internal/services"

	"github.com/gin-gonic/gin"
)

// ListAuditLogs returns searchable, filterable, paginated audit trail records.
func (h *Handler) ListAuditLogs(c *gin.Context) {
	pg := parsePagination(c, "created_at", map[string]string{
		"id":         "id",
		"created_at": "created_at",
		"action":     "action",
		"resource":   "resource",
		"result":     "result",
	})

	query := h.DB.Model(&models.AuditLog{})
	if search := strings.TrimSpace(c.Query("search")); search != "" {
		like := "%" + search + "%"
		query = query.Where("username LIKE ? OR action LIKE ? OR resource LIKE ? OR details LIKE ?", like, like, like, like)
	}
	if action := strings.TrimSpace(c.Query("action")); action != "" {
		query = query.Where("action = ?", action)
	}
	if resource := strings.TrimSpace(c.Query("resource")); resource != "" {
		query = query.Where("resource = ?", resource)
	}
	if result := strings.TrimSpace(c.Query("result")); result != "" {
		query = query.Where("result = ?", result)
	}

	var total int64
	query.Count(&total)

	var logs []models.AuditLog
	if err := query.Order(pg.SortBy + " " + pg.Order).Limit(pg.Limit).Offset(pg.Offset).Find(&logs).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to fetch audit logs"})
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"data":  logs,
		"total": total,
		"page":  pg.Page,
		"limit": pg.Limit,
	})
}

// GetSettings returns configurable platform settings and integration diagnostics.
func (h *Handler) GetSettings(c *gin.Context) {
	var settings []models.PlatformSetting
	h.DB.Order("id asc").Find(&settings)

	nmapBin := h.getNmapBinary()
	_, nmapErr := exec.LookPath(nmapBin)

	c.JSON(http.StatusOK, gin.H{
		"settings": settings,
		"diagnostics": gin.H{
			"environment":    h.Config.AppEnv,
			"database":       "SQLite (GORM)",
			"nmap_enabled":   h.Config.NmapEnabled,
			"nmap_available": h.Config.NmapEnabled && nmapErr == nil,
			"nmap_binary":    nmapBin,
		},
	})
}

// UpdateSettings updates platform settings (Admin only).
func (h *Handler) UpdateSettings(c *gin.Context) {
	var req struct {
		Settings map[string]string `json:"settings" binding:"required"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid settings payload"})
		return
	}

	for key, val := range req.Settings {
		k := strings.TrimSpace(key)
		if k == "" {
			continue
		}
		var setting models.PlatformSetting
		if err := h.DB.Where("key = ?", k).First(&setting).Error; err == nil {
			setting.Value = strings.TrimSpace(val)
			_ = h.DB.Save(&setting).Error
		} else {
			_ = h.DB.Create(&models.PlatformSetting{
				Key:   k,
				Value: strings.TrimSpace(val),
			}).Error
		}
	}

	uid, uname, _ := currentUser(c)
	services.RecordAudit(h.DB, c, &uid, uname, "SETTINGS_UPDATE", "Settings", "platform", "Updated CyberGuard X platform settings", "Success")

	var updated []models.PlatformSetting
	h.DB.Order("id asc").Find(&updated)
	c.JSON(http.StatusOK, gin.H{"message": "Settings updated successfully", "settings": updated})
}
