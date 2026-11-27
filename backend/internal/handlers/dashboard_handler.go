package handlers

import (
	"math"
	"net/http"
	"sort"
	"time"

	"cyberguard-x/internal/models"
	"cyberguard-x/internal/services"

	"github.com/gin-gonic/gin"
)

// GetDashboard aggregates live metrics, charts, recent activity, and risk standing directly from SQLite.
func (h *Handler) GetDashboard(c *gin.Context) {
	var assets []models.Asset
	var vulns []models.Vulnerability
	var sims []models.Simulation
	var detections []models.DetectionResult
	var tasks []models.RemediationTask
	var events []models.SecurityEvent
	var scans []models.Scan

	h.DB.Find(&assets)
	h.DB.Preload("Asset").Find(&vulns)
	h.DB.Find(&sims)
	h.DB.Find(&detections)
	h.DB.Find(&tasks)
	h.DB.Order("timestamp desc").Limit(8).Find(&events)
	h.DB.Order("created_at desc").Limit(5).Find(&scans)

	sevCounts := map[string]int{
		"Critical": 0,
		"High":     0,
		"Medium":   0,
		"Low":      0,
		"None":     0,
		"Unknown":  0,
	}
	vulnsByAsset := make(map[uint][]models.Vulnerability)
	for _, v := range vulns {
		sevCounts[v.Severity]++
		vulnsByAsset[v.AssetID] = append(vulnsByAsset[v.AssetID], v)
	}

	weights := services.LoadRiskWeights(h.DB)
	var assetSummaries []services.AssetRiskSummary
	for _, a := range assets {
		assetSummaries = append(assetSummaries, services.CalculateAssetRisk(a, vulnsByAsset[a.ID], weights))
	}
	sort.Slice(assetSummaries, func(i, j int) bool {
		return assetSummaries[i].RiskPriorityScore > assetSummaries[j].RiskPriorityScore
	})
	top5Assets := assetSummaries
	if len(top5Assets) > 5 {
		top5Assets = top5Assets[:5]
	}

	overallRiskScore := services.ComputeOverallRiskScore(assetSummaries)

	activeSims := 0
	for _, s := range sims {
		if s.Status == "Completed" || s.Status == "Pending" {
			activeSims++
		}
	}

	detectedCount := 0
	for _, d := range detections {
		if d.Detected {
			detectedCount++
		}
	}
	detectionRate := 0.0
	if len(detections) > 0 {
		detectionRate = math.Round((float64(detectedCount)/float64(len(detections)))*1000) / 10
	}

	remCounts := map[string]int{
		"Open":          0,
		"In Progress":   0,
		"Resolved":      0,
		"Accepted Risk": 0,
	}
	pendingTasks := 0
	overdueTasks := 0
	now := time.Now().UTC()
	for _, t := range tasks {
		remCounts[t.Status]++
		if t.Status == "Open" || t.Status == "In Progress" {
			pendingTasks++
			if t.DueDate != nil && t.DueDate.Before(now) {
				overdueTasks++
			}
		}
	}

	// Build risk trend series from historical detection dates in DB over the last 14 days (grouped every 2 days)
	riskTrend := buildRiskTrend(vulns, assets, weights, now)

	severityChart := []gin.H{
		{"name": "Critical", "count": sevCounts["Critical"]},
		{"name": "High", "count": sevCounts["High"]},
		{"name": "Medium", "count": sevCounts["Medium"]},
		{"name": "Low", "count": sevCounts["Low"]},
		{"name": "Unknown", "count": sevCounts["Unknown"] + sevCounts["None"]},
	}

	remediationChart := []gin.H{
		{"status": "Open", "count": remCounts["Open"]},
		{"status": "In Progress", "count": remCounts["In Progress"]},
		{"status": "Resolved", "count": remCounts["Resolved"]},
		{"status": "Accepted Risk", "count": remCounts["Accepted Risk"]},
	}

	c.JSON(http.StatusOK, gin.H{
		"metrics": gin.H{
			"total_assets":                len(assets),
			"total_vulnerabilities":       len(vulns),
			"critical_vulnerabilities":    sevCounts["Critical"],
			"high_vulnerabilities":        sevCounts["High"],
			"active_security_simulations": activeSims,
			"detection_success_rate":      detectionRate,
			"pending_remediation_tasks":   pendingTasks,
			"overdue_remediation_tasks":   overdueTasks,
			"overall_security_risk_score": overallRiskScore,
		},
		"severity_distribution":  severityChart,
		"risk_trend":             riskTrend,
		"recent_security_events": events,
		"recent_scans":           scans,
		"top_vulnerable_assets":  top5Assets,
		"remediation_progress":   remediationChart,
	})
}

func buildRiskTrend(vulns []models.Vulnerability, assets []models.Asset, weights services.RiskWeights, now time.Time) []gin.H {
	var trend []gin.H
	// Compute cumulative risk posture across 7 time checkpoints (every 3 days up to today)
	for i := 6; i >= 0; i-- {
		cutoff := now.Add(-time.Duration(i*3) * 24 * time.Hour)
		vulnsAtTime := make(map[uint][]models.Vulnerability)
		openCount := 0
		for _, v := range vulns {
			if !v.DetectionDate.After(cutoff) {
				snap := v
				// If resolved after cutoff, treat as open at that historical point
				if v.Status == "Resolved" && v.UpdatedAt.After(cutoff) {
					snap.Status = "Open"
				}
				if snap.Status == "Open" || snap.Status == "In Progress" {
					openCount++
				}
				vulnsAtTime[v.AssetID] = append(vulnsAtTime[v.AssetID], snap)
			}
		}
		var summaries []services.AssetRiskSummary
		for _, a := range assets {
			if !a.CreatedAt.After(cutoff) || len(vulnsAtTime[a.ID]) > 0 {
				summaries = append(summaries, services.CalculateAssetRisk(a, vulnsAtTime[a.ID], weights))
			}
		}
		score := services.ComputeOverallRiskScore(summaries)
		trend = append(trend, gin.H{
			"date":          cutoff.Format("Jan 02"),
			"risk_score":    score,
			"open_findings": openCount,
		})
	}
	return trend
}
