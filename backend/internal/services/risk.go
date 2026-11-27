package services

import (
	"math"
	"sort"
	"strconv"
	"strings"

	"cyberguard-x/internal/models"

	"gorm.io/gorm"
)

// RiskWeights holds configurable weights for the CyberGuard Risk Priority Score.
type RiskWeights struct {
	CVSSWeight        float64 `json:"cvss_weight"`
	CriticalityWeight float64 `json:"criticality_weight"`
	RemediationWeight float64 `json:"remediation_weight"`
	FormulaDoc        string  `json:"formula_doc"`
}

// AssetRiskSummary represents the computed risk standing of an inventoried asset.
type AssetRiskSummary struct {
	AssetID              uint    `json:"asset_id"`
	AssetName            string  `json:"asset_name"`
	IPOrHostname         string  `json:"ip_or_hostname"`
	AssetType            string  `json:"asset_type"`
	BusinessCriticality  string  `json:"business_criticality"`
	TotalVulnerabilities int     `json:"total_vulnerabilities"`
	OpenVulnerabilities  int     `json:"open_vulnerabilities"`
	CriticalCount        int     `json:"critical_count"`
	HighCount            int     `json:"high_count"`
	RiskPriorityScore    float64 `json:"risk_priority_score"` // Custom CyberGuard Risk Priority Score (0-100), not official CVSS
	RiskTier             string  `json:"risk_tier"`
}

// DefaultRiskWeights returns the standard CyberGuard Risk Priority Score weights.
func DefaultRiskWeights() RiskWeights {
	return RiskWeights{
		CVSSWeight:        0.50,
		CriticalityWeight: 0.30,
		RemediationWeight: 0.20,
		FormulaDoc:        "CyberGuard Risk Priority Score (0-100) = Normalized weighted combination of (Peak & Aggregate CVSS Severity [50%], Asset Business Criticality [30%], and Unresolved Remediation Exposure [20%]). Explicitly distinct from official CVSS.",
	}
}

// LoadRiskWeights reads custom risk weights from platform_settings if available.
func LoadRiskWeights(db *gorm.DB) RiskWeights {
	w := DefaultRiskWeights()
	if db == nil {
		return w
	}
	var settings []models.PlatformSetting
	if err := db.Where("key IN ?", []string{"risk_weight_cvss", "risk_weight_criticality", "risk_weight_remediation"}).Find(&settings).Error; err != nil {
		return w
	}
	for _, s := range settings {
		if val, err := strconv.ParseFloat(s.Value, 64); err == nil && val >= 0 && val <= 1 {
			switch s.Key {
			case "risk_weight_cvss":
				w.CVSSWeight = val
			case "risk_weight_criticality":
				w.CriticalityWeight = val
			case "risk_weight_remediation":
				w.RemediationWeight = val
			}
		}
	}
	total := w.CVSSWeight + w.CriticalityWeight + w.RemediationWeight
	if total > 0 {
		w.CVSSWeight = w.CVSSWeight / total
		w.CriticalityWeight = w.CriticalityWeight / total
		w.RemediationWeight = w.RemediationWeight / total
	} else {
		w = DefaultRiskWeights()
	}
	return w
}

// SeverityFromCVSS calculates severity strictly from CVSS v3 ranges when CVSS is present.
// When score is nil, it preserves a valid supplied severity or defaults to "Unknown" without inventing a score.
// When score is 0.0, it explicitly returns "None" (distinguishing 0.0 from missing nil).
func SeverityFromCVSS(score *float64, suppliedSeverity string) (string, bool) {
	if score != nil {
		s := *score
		if s < 0 || s > 10 {
			return "", false
		}
		switch {
		case s >= 9.0:
			return "Critical", true
		case s >= 7.0:
			return "High", true
		case s >= 4.0:
			return "Medium", true
		case s >= 0.1:
			return "Low", true
		default:
			return "None", true
		}
	}

	normalized := NormalizeSeverity(suppliedSeverity)
	if normalized == "" {
		return "Unknown", true
	}
	return normalized, true
}

// NormalizeSeverity validates and normalizes severity labels.
func NormalizeSeverity(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return "Critical"
	case "high":
		return "High"
	case "medium":
		return "Medium"
	case "low":
		return "Low"
	case "none", "info", "informational":
		return "None"
	case "unknown":
		return "Unknown"
	default:
		return ""
	}
}

func severityBasePoints(v models.Vulnerability) float64 {
	if v.CVSSScore != nil {
		return (*v.CVSSScore) * 10.0 // 0-100 scale
	}
	switch v.Severity {
	case "Critical":
		return 92.0
	case "High":
		return 76.0
	case "Medium":
		return 52.0
	case "Low":
		return 24.0
	case "None":
		return 0.0
	default:
		return 35.0 // Unknown unrated baseline
	}
}

func criticalityPoints(c string) float64 {
	switch strings.ToLower(strings.TrimSpace(c)) {
	case "critical":
		return 100.0
	case "high":
		return 78.0
	case "medium":
		return 52.0
	case "low":
		return 25.0
	default:
		return 50.0
	}
}

func statusExposureFactor(status string) float64 {
	switch status {
	case "Open":
		return 1.0
	case "In Progress":
		return 0.65
	case "Accepted Risk":
		return 0.20
	case "Resolved":
		return 0.0
	default:
		return 1.0
	}
}

// CalculateAssetRisk computes the project-specific CyberGuard Risk Priority Score (0-100) for an asset.
func CalculateAssetRisk(asset models.Asset, vulns []models.Vulnerability, weights RiskWeights) AssetRiskSummary {
	summary := AssetRiskSummary{
		AssetID:              asset.ID,
		AssetName:            asset.Name,
		IPOrHostname:         asset.IPOrHostname,
		AssetType:            asset.AssetType,
		BusinessCriticality:  asset.BusinessCriticality,
		TotalVulnerabilities: len(vulns),
	}

	if len(vulns) == 0 {
		return summary
	}

	var peakCVSSComponent float64
	var activeExposureSum float64
	var unresolvedFactorSum float64

	for _, v := range vulns {
		if v.Severity == "Critical" && v.Status != "Resolved" {
			summary.CriticalCount++
		}
		if v.Severity == "High" && v.Status != "Resolved" {
			summary.HighCount++
		}
		factor := statusExposureFactor(v.Status)
		if v.Status == "Open" || v.Status == "In Progress" {
			summary.OpenVulnerabilities++
		}
		if factor == 0 {
			continue
		}
		base := severityBasePoints(v)
		effective := base * factor
		if effective > peakCVSSComponent {
			peakCVSSComponent = effective
		}
		activeExposureSum += effective
		unresolvedFactorSum += factor
	}

	if activeExposureSum == 0 {
		summary.RiskPriorityScore = 0
		summary.RiskTier = "Low"
		return summary
	}

	// Density boost for multiple unresolved findings capped at +20 points on the 100-pt CVSS component
	cvssComposite := math.Min(100.0, peakCVSSComponent*0.82+math.Min(20.0, activeExposureSum*0.08))
	critScore := criticalityPoints(asset.BusinessCriticality)
	remediationPressure := math.Min(100.0, unresolvedFactorSum*28.0)

	rawScore := (cvssComposite * weights.CVSSWeight) +
		(critScore * weights.CriticalityWeight) +
		(remediationPressure * weights.RemediationWeight)

	rounded := math.Round(math.Min(100.0, math.Max(0.0, rawScore))*10) / 10
	summary.RiskPriorityScore = rounded
	summary.RiskTier = RiskTierFromScore(rounded)
	return summary
}

// RiskTierFromScore converts a 0-100 CyberGuard Risk Priority Score into a qualitative tier.
func RiskTierFromScore(score float64) string {
	switch {
	case score >= 80:
		return "Critical"
	case score >= 60:
		return "High"
	case score >= 35:
		return "Medium"
	default:
		return "Low"
	}
}

// ComputeOverallRiskScore calculates the organization-wide risk score (0-100) from asset summaries.
func ComputeOverallRiskScore(summaries []AssetRiskSummary) float64 {
	if len(summaries) == 0 {
		return 0
	}
	sorted := make([]AssetRiskSummary, len(summaries))
	copy(sorted, summaries)
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].RiskPriorityScore > sorted[j].RiskPriorityScore
	})

	var weightedSum float64
	var weightTotal float64
	for idx, s := range sorted {
		w := 1.0
		if idx < 3 {
			w = 1.5 // Top riskiest assets carry slightly higher organizational weight
		}
		weightedSum += s.RiskPriorityScore * w
		weightTotal += w
	}
	if weightTotal == 0 {
		return 0
	}
	return math.Round((weightedSum/weightTotal)*10) / 10
}
