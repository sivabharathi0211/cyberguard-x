package handlers

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"cyberguard-x/internal/models"
	"cyberguard-x/internal/services"

	"github.com/gin-gonic/gin"
)

type remediationInput struct {
	Title           string `json:"title" binding:"required,min=3,max=255"`
	Description     string `json:"description"`
	VulnerabilityID *uint  `json:"vulnerability_id"`
	AssetID         *uint  `json:"asset_id"`
	AssignedTo      string `json:"assigned_to" binding:"required"`
	DueDate         string `json:"due_date"`
	Status          string `json:"status"`
	Priority        string `json:"priority"`
	Notes           string `json:"notes"`
}

// ListRemediationTasks returns paginated remediation tasks plus overdue/completed metrics.
func (h *Handler) ListRemediationTasks(c *gin.Context) {
	pg := parsePagination(c, "created_at", map[string]string{
		"id":         "id",
		"due_date":   "due_date",
		"priority":   "priority",
		"status":     "status",
		"created_at": "created_at",
	})

	query := h.DB.Model(&models.RemediationTask{}).Preload("Asset").Preload("Vulnerability")
	if search := strings.TrimSpace(c.Query("search")); search != "" {
		like := "%" + search + "%"
		query = query.Where("title LIKE ? OR assigned_to LIKE ? OR notes LIKE ?", like, like, like)
	}
	if status := strings.TrimSpace(c.Query("status")); status != "" {
		query = query.Where("status = ?", status)
	}
	if priority := strings.TrimSpace(c.Query("priority")); priority != "" {
		query = query.Where("priority = ?", priority)
	}
	if c.Query("overdue") == "true" {
		query = query.Where("status IN ? AND due_date < ?", []string{"Open", "In Progress"}, time.Now().UTC())
	}

	var total int64
	query.Count(&total)

	var tasks []models.RemediationTask
	if err := query.Order(pg.SortBy + " " + pg.Order).Limit(pg.Limit).Offset(pg.Offset).Find(&tasks).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to fetch remediation tasks"})
		return
	}

	// Summary counts across all tasks
	var allTasks []models.RemediationTask
	h.DB.Find(&allTasks)
	now := time.Now().UTC()
	summary := map[string]int{"open": 0, "in_progress": 0, "resolved": 0, "accepted_risk": 0, "overdue": 0, "total": len(allTasks)}
	for _, t := range allTasks {
		switch t.Status {
		case "Open":
			summary["open"]++
		case "In Progress":
			summary["in_progress"]++
		case "Resolved":
			summary["resolved"]++
		case "Accepted Risk":
			summary["accepted_risk"]++
		}
		if (t.Status == "Open" || t.Status == "In Progress") && t.DueDate != nil && t.DueDate.Before(now) {
			summary["overdue"]++
		}
	}

	c.JSON(http.StatusOK, gin.H{
		"data":    tasks,
		"total":   total,
		"page":    pg.Page,
		"limit":   pg.Limit,
		"summary": summary,
	})
}

// CreateRemediationTask creates a new remediation task linked optionally to a vulnerability/asset.
func (h *Handler) CreateRemediationTask(c *gin.Context) {
	var req remediationInput
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid remediation task: " + err.Error()})
		return
	}

	status := strings.TrimSpace(req.Status)
	if status == "" {
		status = "Open"
	}
	if !validVulnStatuses[status] {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Status must be Open, In Progress, Resolved, or Accepted Risk"})
		return
	}

	priority := strings.TrimSpace(req.Priority)
	if priority == "" {
		priority = "High"
	}

	var duePtr *time.Time
	if strings.TrimSpace(req.DueDate) != "" {
		if parsed, err := time.Parse("2006-01-02", strings.TrimSpace(req.DueDate)); err == nil {
			u := parsed.UTC()
			duePtr = &u
		} else if parsedRFC, err2 := time.Parse(time.RFC3339, strings.TrimSpace(req.DueDate)); err2 == nil {
			u := parsedRFC.UTC()
			duePtr = &u
		}
	}

	task := models.RemediationTask{
		Title:           strings.TrimSpace(req.Title),
		Description:     strings.TrimSpace(req.Description),
		VulnerabilityID: req.VulnerabilityID,
		AssetID:         req.AssetID,
		AssignedTo:      strings.TrimSpace(req.AssignedTo),
		DueDate:         duePtr,
		Status:          status,
		Priority:        priority,
		Notes:           strings.TrimSpace(req.Notes),
	}
	if status == "Resolved" {
		now := time.Now().UTC()
		task.CompletedAt = &now
	}

	if err := h.DB.Create(&task).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to create remediation task"})
		return
	}
	h.DB.Preload("Asset").Preload("Vulnerability").First(&task, task.ID)

	uid, uname, _ := currentUser(c)
	services.RecordAudit(h.DB, c, &uid, uname, "REMEDIATION_CREATE", "RemediationTask", fmt.Sprintf("%d", task.ID), "Created remediation task "+task.Title, "Success")
	c.JSON(http.StatusCreated, gin.H{"data": task})
}

// UpdateRemediationTask updates remediation status, assignee, due date, and notes.
func (h *Handler) UpdateRemediationTask(c *gin.Context) {
	var task models.RemediationTask
	if err := h.DB.First(&task, c.Param("id")).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Remediation task not found"})
		return
	}

	var req remediationInput
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid remediation payload: " + err.Error()})
		return
	}

	status := strings.TrimSpace(req.Status)
	if status == "" {
		status = task.Status
	}
	if !validVulnStatuses[status] {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Status must be Open, In Progress, Resolved, or Accepted Risk"})
		return
	}

	task.Title = strings.TrimSpace(req.Title)
	task.Description = strings.TrimSpace(req.Description)
	task.AssignedTo = strings.TrimSpace(req.AssignedTo)
	if strings.TrimSpace(req.Priority) != "" {
		task.Priority = strings.TrimSpace(req.Priority)
	}
	task.Notes = strings.TrimSpace(req.Notes)
	task.VulnerabilityID = req.VulnerabilityID
	task.AssetID = req.AssetID

	if strings.TrimSpace(req.DueDate) != "" {
		if parsed, err := time.Parse("2006-01-02", strings.TrimSpace(req.DueDate)); err == nil {
			u := parsed.UTC()
			task.DueDate = &u
		} else if parsedRFC, err2 := time.Parse(time.RFC3339, strings.TrimSpace(req.DueDate)); err2 == nil {
			u := parsedRFC.UTC()
			task.DueDate = &u
		}
	}

	task.Status = status
	if status == "Resolved" && task.CompletedAt == nil {
		now := time.Now().UTC()
		task.CompletedAt = &now
	} else if status != "Resolved" {
		task.CompletedAt = nil
	}

	if err := h.DB.Save(&task).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to update remediation task"})
		return
	}

	// Sync linked vulnerability status when remediation is updated
	if task.VulnerabilityID != nil {
		_ = h.DB.Model(&models.Vulnerability{}).Where("id = ?", *task.VulnerabilityID).Update("status", status).Error
	}

	h.DB.Preload("Asset").Preload("Vulnerability").First(&task, task.ID)
	uid, uname, _ := currentUser(c)
	services.RecordAudit(h.DB, c, &uid, uname, "REMEDIATION_UPDATE", "RemediationTask", fmt.Sprintf("%d", task.ID), fmt.Sprintf("Updated task '%s' to status %s", task.Title, task.Status), "Success")
	c.JSON(http.StatusOK, gin.H{"data": task})
}
