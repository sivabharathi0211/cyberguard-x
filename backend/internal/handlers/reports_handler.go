package handlers

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"cyberguard-x/internal/models"
	"cyberguard-x/internal/reports"
	"cyberguard-x/internal/services"

	"github.com/gin-gonic/gin"
)

type generateReportRequest struct {
	ReportType string `json:"report_type" binding:"required"`
	Format     string `json:"format" binding:"required"` // PDF or CSV
	Title      string `json:"title"`
}

// ListReports returns all generated report records and supported report templates.
func (h *Handler) ListReports(c *gin.Context) {
	var list []models.Report
	if err := h.DB.Order("created_at desc").Find(&list).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to list reports"})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"data":              list,
		"report_types":      reports.SupportedReportTypes,
		"supported_formats": []string{"PDF", "CSV"},
	})
}

// GenerateReport builds a real PDF or CSV report from live database records.
func (h *Handler) GenerateReport(c *gin.Context) {
	var req generateReportRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Report type and format (PDF or CSV) are required"})
		return
	}

	if !reports.IsValidReportType(req.ReportType) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Unsupported report type"})
		return
	}
	fmtUpper := strings.ToUpper(strings.TrimSpace(req.Format))
	if fmtUpper != "PDF" && fmtUpper != "CSV" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Format must be PDF or CSV"})
		return
	}

	uid, uname, _ := currentUser(c)
	data, err := reports.BuildReportData(h.DB, req.ReportType, uname)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	outDir := filepath.Join(h.Config.UploadDir, "reports")
	fileName, filePath, summaryJSON, err := reports.GenerateReportFile(data, fmtUpper, outDir)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to generate report: " + err.Error()})
		return
	}

	title := strings.TrimSpace(req.Title)
	if title == "" {
		title = fmt.Sprintf("%s (%s)", data.ReportType, data.GeneratedAt.Format("2006-01-02"))
	}

	rec := models.Report{
		Title:           title,
		ReportType:      data.ReportType,
		Format:          fmtUpper,
		GeneratedByID:   uid,
		GeneratedByName: uname,
		FileName:        fileName,
		FilePath:        filePath,
		SummaryJSON:     summaryJSON,
	}
	if err := h.DB.Create(&rec).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to persist report metadata"})
		return
	}

	services.RecordAudit(h.DB, c, &uid, uname, "REPORT_GENERATE", "Report", fmt.Sprintf("%d", rec.ID), fmt.Sprintf("Generated %s report (%s)", rec.ReportType, rec.Format), "Success")
	c.JSON(http.StatusCreated, gin.H{"data": rec})
}

// DownloadReport streams a previously generated PDF or CSV report file.
func (h *Handler) DownloadReport(c *gin.Context) {
	var rec models.Report
	if err := h.DB.First(&rec, c.Param("id")).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Report not found"})
		return
	}

	if _, err := os.Stat(rec.FilePath); err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Generated report file missing on disk"})
		return
	}

	if strings.EqualFold(rec.Format, "PDF") {
		c.Header("Content-Type", "application/pdf")
	} else {
		c.Header("Content-Type", "text/csv; charset=utf-8")
	}
	c.FileAttachment(rec.FilePath, rec.FileName)
}
