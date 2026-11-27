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

// GetRiskAnalytics provides asset risk rankings, severity breakdown, critical asset exposure,
// remediation performance, and transparent CyberGuard Risk Priority Score documentation.
func (h *Handler) GetRiskAnalytics(c *gin.Context) {
	var assets []models.Asset
	var vulns []models.Vulnerability
	var tasks []models.RemediationTask

	h.DB.Find(&assets)
	h.DB.Find(&vulns)
	h.DB.Find(&tasks)

	weights := services.LoadRiskWeights(h.DB)
	vulnsByAsset := make(map[uint][]models.Vulnerability)
	sevCounts := map[string]int{"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "None": 0, "Unknown": 0}
	unresolvedBySev := map[string]int{"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Unknown": 0}

	for _, v := range vulns {
		vulnsByAsset[v.AssetID] = append(vulnsByAsset[v.AssetID], v)
		sevCounts[v.Severity]++
		if v.Status == "Open" || v.Status == "In Progress" {
			if v.Severity == "None" {
				unresolvedBySev["Unknown"]++
			} else {
				unresolvedBySev[v.Severity]++
			}
		}
	}

	var rankings []services.AssetRiskSummary
	var criticalExposure []services.AssetRiskSummary
	for _, a := range assets {
		summary := services.CalculateAssetRisk(a, vulnsByAsset[a.ID], weights)
		rankings = append(rankings, summary)
		if a.BusinessCriticality == "Critical" || a.BusinessCriticality == "High" {
			criticalExposure = append(criticalExposure, summary)
		}
	}

	sort.Slice(rankings, func(i, j int) bool {
		return rankings[i].RiskPriorityScore > rankings[j].RiskPriorityScore
	})
	sort.Slice(criticalExposure, func(i, j int) bool {
		return criticalExposure[i].RiskPriorityScore > criticalExposure[j].RiskPriorityScore
	})

	overallRisk := services.ComputeOverallRiskScore(rankings)
	trend := buildRiskTrend(vulns, assets, weights, time.Now().UTC())

	resolvedTasks := 0
	overdueTasks := 0
	now := time.Now().UTC()
	var resolutionHoursTotal float64
	resolutionSamples := 0
	for _, t := range tasks {
		if t.Status == "Resolved" {
			resolvedTasks++
			if t.CompletedAt != nil {
				resolutionHoursTotal += t.CompletedAt.Sub(t.CreatedAt).Hours()
				resolutionSamples++
			}
		} else if (t.Status == "Open" || t.Status == "In Progress") && t.DueDate != nil && t.DueDate.Before(now) {
			overdueTasks++
		}
	}
	completionRate := 0.0
	if len(tasks) > 0 {
		completionRate = math.Round((float64(resolvedTasks)/float64(len(tasks)))*1000) / 10
	}
	avgResolutionHours := 0.0
	if resolutionSamples > 0 {
		avgResolutionHours = math.Round((resolutionHoursTotal/float64(resolutionSamples))*10) / 10
	}

	c.JSON(http.StatusOK, gin.H{
		"overall_risk_score": overallRisk,
		"score_label":        "CyberGuard Risk Priority Score (0-100, project-specific prioritization metric — distinct from official CVSS)",
		"weights":            weights,
		"asset_risk_ranking": rankings,
		"critical_exposure":  criticalExposure,
		"severity_distribution": []gin.H{
			{"name": "Critical", "total": sevCounts["Critical"], "unresolved": unresolvedBySev["Critical"]},
			{"name": "High", "total": sevCounts["High"], "unresolved": unresolvedBySev["High"]},
			{"name": "Medium", "total": sevCounts["Medium"], "unresolved": unresolvedBySev["Medium"]},
			{"name": "Low", "total": sevCounts["Low"], "unresolved": unresolvedBySev["Low"]},
			{"name": "Unknown", "total": sevCounts["Unknown"] + sevCounts["None"], "unresolved": unresolvedBySev["Unknown"]},
		},
		"risk_trend": trend,
		"remediation_performance": gin.H{
			"total_tasks":          len(tasks),
			"resolved_tasks":       resolvedTasks,
			"overdue_tasks":        overdueTasks,
			"completion_rate":      completionRate,
			"avg_resolution_hours": avgResolutionHours,
		},
	})
}
