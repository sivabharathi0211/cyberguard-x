package reports

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"cyberguard-x/internal/models"
	"cyberguard-x/internal/services"

	"github.com/go-pdf/fpdf"
	"gorm.io/gorm"
)

// SupportedReportTypes lists all valid CyberGuard X report templates.
var SupportedReportTypes = []string{
	"Executive Security Summary",
	"Asset Inventory Report",
	"Vulnerability Assessment Report",
	"Security Simulation Report",
	"Detection Validation Report",
	"Remediation Report",
}

// ReportData aggregates real database records for PDF and CSV generation.
type ReportData struct {
	ProjectTitle       string
	OrganizationName   string
	ReportType         string
	GeneratedAt        time.Time
	GeneratedBy        string
	ExecutiveSummary   string
	KeyMetrics         [][2]string
	SeverityBreakdown  map[string]int
	Headers            []string
	Rows               [][]string
	RecommendedActions []string
}

// IsValidReportType checks whether the requested report type is supported.
func IsValidReportType(rt string) bool {
	for _, valid := range SupportedReportTypes {
		if strings.EqualFold(strings.TrimSpace(rt), valid) {
			return true
		}
	}
	return false
}

// NormalizeReportType returns canonical report type casing.
func NormalizeReportType(rt string) string {
	for _, valid := range SupportedReportTypes {
		if strings.EqualFold(strings.TrimSpace(rt), valid) {
			return valid
		}
	}
	return ""
}

// BuildReportData queries actual SQLite records to populate the chosen report type.
func BuildReportData(db *gorm.DB, reportType, generatedBy string) (*ReportData, error) {
	canonical := NormalizeReportType(reportType)
	if canonical == "" {
		return nil, fmt.Errorf("unsupported report type: %s", reportType)
	}

	var orgSetting models.PlatformSetting
	orgName := "CyberGuard X SOC Lab"
	if err := db.Where("key = ?", "organization_name").First(&orgSetting).Error; err == nil && orgSetting.Value != "" {
		orgName = orgSetting.Value
	}

	var assets []models.Asset
	var vulns []models.Vulnerability
	var sims []models.Simulation
	var detections []models.DetectionResult
	var tasks []models.RemediationTask

	db.Order("id asc").Find(&assets)
	db.Preload("Asset").Order("id asc").Find(&vulns)
	db.Preload("Asset").Order("id desc").Find(&sims)
	db.Order("id desc").Find(&detections)
	db.Preload("Asset").Preload("Vulnerability").Order("id asc").Find(&tasks)

	sevCounts := map[string]int{"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "None": 0, "Unknown": 0}
	openVulns := 0
	for _, v := range vulns {
		sevCounts[v.Severity]++
		if v.Status == "Open" || v.Status == "In Progress" {
			openVulns++
		}
	}

	weights := services.LoadRiskWeights(db)
	vulnsByAsset := make(map[uint][]models.Vulnerability)
	for _, v := range vulns {
		vulnsByAsset[v.AssetID] = append(vulnsByAsset[v.AssetID], v)
	}
	var assetSummaries []services.AssetRiskSummary
	for _, a := range assets {
		assetSummaries = append(assetSummaries, services.CalculateAssetRisk(a, vulnsByAsset[a.ID], weights))
	}
	overallRisk := services.ComputeOverallRiskScore(assetSummaries)

	detectedCount := 0
	for _, d := range detections {
		if d.Detected {
			detectedCount++
		}
	}
	detectionRate := 0.0
	if len(detections) > 0 {
		detectionRate = (float64(detectedCount) / float64(len(detections))) * 100.0
	}

	pendingTasks := 0
	overdueTasks := 0
	now := time.Now().UTC()
	for _, t := range tasks {
		if t.Status == "Open" || t.Status == "In Progress" {
			pendingTasks++
			if t.DueDate != nil && t.DueDate.Before(now) {
				overdueTasks++
			}
		}
	}

	data := &ReportData{
		ProjectTitle:      "CYBERGUARD X - Integrated Cyber Defence & Validation Suite",
		OrganizationName:  orgName,
		ReportType:        canonical,
		GeneratedAt:       now,
		GeneratedBy:       generatedBy,
		SeverityBreakdown: sevCounts,
	}

	switch canonical {
	case "Executive Security Summary":
		data.ExecutiveSummary = fmt.Sprintf(
			"Executive posture snapshot for %s. Across %d inventoried assets, %d total vulnerabilities (%d unresolved) yield a CyberGuard Risk Priority Score of %.1f/100. Safe authorised detection validation stands at %.1f%% (%d/%d scenarios matched from imported telemetry), with %d pending remediation tasks (%d overdue).",
			orgName, len(assets), len(vulns), openVulns, overallRisk, detectionRate, detectedCount, len(detections), pendingTasks, overdueTasks,
		)
		data.KeyMetrics = [][2]string{
			{"Total Assets", fmt.Sprintf("%d", len(assets))},
			{"Total Vulnerabilities", fmt.Sprintf("%d (%d unresolved)", len(vulns), openVulns)},
			{"Critical / High Findings", fmt.Sprintf("%d Critical / %d High", sevCounts["Critical"], sevCounts["High"])},
			{"Overall CyberGuard Risk Score", fmt.Sprintf("%.1f / 100", overallRisk)},
			{"Detection Validation Rate", fmt.Sprintf("%.1f%% (%d/%d)", detectionRate, detectedCount, len(detections))},
			{"Pending / Overdue Tasks", fmt.Sprintf("%d pending (%d overdue)", pendingTasks, overdueTasks)},
		}
		data.Headers = []string{"Asset", "Target", "Criticality", "Open Vulns", "Critical", "Risk Priority Score"}
		for _, s := range assetSummaries {
			data.Rows = append(data.Rows, []string{
				s.AssetName, s.IPOrHostname, s.BusinessCriticality,
				fmt.Sprintf("%d", s.OpenVulnerabilities), fmt.Sprintf("%d", s.CriticalCount),
				fmt.Sprintf("%.1f (%s)", s.RiskPriorityScore, s.RiskTier),
			})
		}
		data.RecommendedActions = []string{
			"Prioritize remediation of all Critical and High vulnerabilities on Critical business assets.",
			"Close overdue remediation tasks immediately and verify patch deployment.",
			"Investigate missed synthetic simulation test IDs in SIEM/EDR correlation pipelines.",
		}

	case "Asset Inventory Report":
		labCount := 0
		critAssets := 0
		for _, a := range assets {
			if a.IsAuthorisedLab {
				labCount++
			}
			if a.BusinessCriticality == "Critical" {
				critAssets++
			}
		}
		data.ExecutiveSummary = fmt.Sprintf(
			"Complete asset register covering %d tracked assets (%d business-critical, %d authorised lab validation targets).",
			len(assets), critAssets, labCount,
		)
		data.KeyMetrics = [][2]string{
			{"Total Inventoried Assets", fmt.Sprintf("%d", len(assets))},
			{"Critical Business Assets", fmt.Sprintf("%d", critAssets)},
			{"Authorised Lab Assets", fmt.Sprintf("%d", labCount)},
			{"Overall Risk Priority Score", fmt.Sprintf("%.1f / 100", overallRisk)},
		}
		data.Headers = []string{"ID", "Asset Name", "IP / Hostname", "Type", "OS", "Env", "Criticality", "Lab Authorised"}
		for _, a := range assets {
			labFlag := "No"
			if a.IsAuthorisedLab {
				labFlag = "Yes"
			}
			data.Rows = append(data.Rows, []string{
				fmt.Sprintf("%d", a.ID), a.Name, a.IPOrHostname, a.AssetType,
				a.OperatingSystem, a.Environment, a.BusinessCriticality, labFlag,
			})
		}
		data.RecommendedActions = []string{
			"Ensure all production assets have assigned owners and up-to-date OS inventories.",
			"Keep IsAuthorisedLab enabled strictly for isolated cyber-range targets.",
		}

	case "Vulnerability Assessment Report":
		data.ExecutiveSummary = fmt.Sprintf(
			"Vulnerability findings register containing %d findings across %d assets. Severity follows CVSS v3 ranges where a CVSS score is present; unrated findings without CVSS are explicitly preserved without score fabrication.",
			len(vulns), len(assets),
		)
		data.KeyMetrics = [][2]string{
			{"Total Findings", fmt.Sprintf("%d", len(vulns))},
			{"Unresolved Findings", fmt.Sprintf("%d", openVulns)},
			{"Critical / High", fmt.Sprintf("%d / %d", sevCounts["Critical"], sevCounts["High"])},
			{"Medium / Low", fmt.Sprintf("%d / %d", sevCounts["Medium"], sevCounts["Low"])},
		}
		data.Headers = []string{"Title", "CVE ID", "Asset", "CVSS", "Severity", "Status", "Source"}
		for _, v := range vulns {
			cvssStr := "Unrated (N/A)"
			if v.CVSSScore != nil {
				cvssStr = fmt.Sprintf("%.1f", *v.CVSSScore)
			}
			assetName := fmt.Sprintf("Asset #%d", v.AssetID)
			if v.Asset != nil {
				assetName = v.Asset.Name
			}
			cve := v.CVEID
			if cve == "" {
				cve = "N/A"
			}
			data.Rows = append(data.Rows, []string{
				v.Title, cve, assetName, cvssStr, v.Severity, v.Status, v.Source,
			})
		}
		data.RecommendedActions = []string{
			"Remediate Critical (9.0-10.0) findings within SLA and validate fixes with follow-up scans.",
			"Review unrated findings lacking CVSS scores and assign risk priority manually.",
		}

	case "Security Simulation Report":
		completedSims := 0
		for _, s := range sims {
			if s.Status == "Completed" {
				completedSims++
			}
		}
		data.ExecutiveSummary = fmt.Sprintf(
			"Authorised security simulation summary covering %d safe synthetic exercises (%d completed). Note: Simulations generate harmless synthetic telemetry events on explicitly authorised private/lab assets and do not represent real cyberattacks.",
			len(sims), completedSims,
		)
		data.KeyMetrics = [][2]string{
			{"Total Simulations", fmt.Sprintf("%d", len(sims))},
			{"Completed Safe Exercises", fmt.Sprintf("%d", completedSims)},
			{"Lab Guardrail Policy", "Enforced (Lab-Only & Non-Public IP)"},
		}
		data.Headers = []string{"Test ID", "Name", "Scenario", "Lab Asset", "Confirmed By", "Status"}
		for _, s := range sims {
			assetName := fmt.Sprintf("Asset #%d", s.AssetID)
			if s.Asset != nil {
				assetName = s.Asset.Name
			}
			data.Rows = append(data.Rows, []string{
				s.TestID, s.Name, s.ScenarioType, assetName, s.ConfirmedBy, s.Status,
			})
		}
		data.RecommendedActions = []string{
			"Export generated simulation Test IDs and verify correlation inside your SIEM/EDR telemetry.",
			"Maintain strict approval records before running any validation scenario.",
		}

	case "Detection Validation Report":
		var delaySum float64
		var delayCount int
		for _, d := range detections {
			if d.DetectionDelaySeconds != nil {
				delaySum += *d.DetectionDelaySeconds
				delayCount++
			}
		}
		avgDelayStr := "N/A"
		if delayCount > 0 {
			avgDelayStr = fmt.Sprintf("%.1f sec", delaySum/float64(delayCount))
		}
		data.ExecutiveSummary = fmt.Sprintf(
			"Detection validation summary based on imported sample/SIEM security events matched against simulation Test IDs. %d of %d scenarios were detected (%.1f%%), with average detection delay of %s. Note: Results reflect imported telemetry batches rather than continuous live endpoint monitoring.",
			detectedCount, len(detections), detectionRate, avgDelayStr,
		)
		data.KeyMetrics = [][2]string{
			{"Total Evaluated Scenarios", fmt.Sprintf("%d", len(detections))},
			{"Detected Scenarios", fmt.Sprintf("%d", detectedCount)},
			{"Missed Scenarios", fmt.Sprintf("%d", len(detections)-detectedCount)},
			{"Detection Success Rate", fmt.Sprintf("%.1f%%", detectionRate)},
			{"Avg Detection Delay", avgDelayStr},
		}
		data.Headers = []string{"Test ID", "Scenario", "Expected Event", "Status", "Delay (s)", "Batch"}
		for _, d := range detections {
			delay := "N/A"
			if d.DetectionDelaySeconds != nil {
				delay = fmt.Sprintf("%.1f", *d.DetectionDelaySeconds)
			}
			data.Rows = append(data.Rows, []string{
				d.TestID, d.ScenarioName, d.ExpectedEventType, d.Status, delay, d.ImportBatchName,
			})
		}
		data.RecommendedActions = []string{
			"Tune SIEM/EDR alerting rules for all Missed scenario Test IDs.",
			"Re-import fresh telemetry batches after rule tuning to confirm improved detection coverage.",
		}

	case "Remediation Report":
		resolvedTasks := 0
		for _, t := range tasks {
			if t.Status == "Resolved" {
				resolvedTasks++
			}
		}
		data.ExecutiveSummary = fmt.Sprintf(
			"Remediation workflow tracking %d tasks: %d resolved, %d pending, and %d currently overdue.",
			len(tasks), resolvedTasks, pendingTasks, overdueTasks,
		)
		data.KeyMetrics = [][2]string{
			{"Total Remediation Tasks", fmt.Sprintf("%d", len(tasks))},
			{"Resolved Tasks", fmt.Sprintf("%d", resolvedTasks)},
			{"Pending Tasks", fmt.Sprintf("%d", pendingTasks)},
			{"Overdue Tasks", fmt.Sprintf("%d", overdueTasks)},
		}
		data.Headers = []string{"Task Title", "Assignee", "Priority", "Status", "Due Date", "Asset"}
		for _, t := range tasks {
			due := "Unscheduled"
			if t.DueDate != nil {
				due = t.DueDate.Format("2006-01-02")
			}
			assetName := "Unlinked"
			if t.Asset != nil {
				assetName = t.Asset.Name
			}
			data.Rows = append(data.Rows, []string{
				t.Title, t.AssignedTo, t.Priority, t.Status, due, assetName,
			})
		}
		data.RecommendedActions = []string{
			"Escalate all overdue remediation tasks with asset owners immediately.",
			"Document compensating controls for any tasks marked Accepted Risk.",
		}
	}

	return data, nil
}

// GenerateReportFile writes either a PDF or CSV file to outputDir and returns filename, filepath, and summary JSON.
func GenerateReportFile(data *ReportData, format, outputDir string) (string, string, string, error) {
	if err := os.MkdirAll(outputDir, 0o755); err != nil {
		return "", "", "", err
	}

	safeSlug := strings.ToLower(strings.ReplaceAll(data.ReportType, " ", "_"))
	ts := data.GeneratedAt.Format("20060102_150405")
	ext := strings.ToLower(strings.TrimSpace(format))
	if ext != "pdf" && ext != "csv" {
		return "", "", "", fmt.Errorf("unsupported report format: %s", format)
	}

	fileName := fmt.Sprintf("cyberguardx_%s_%s.%s", safeSlug, ts, ext)
	filePath := filepath.Join(outputDir, fileName)

	summaryMap := map[string]interface{}{
		"report_type":        data.ReportType,
		"generated_at":       data.GeneratedAt.Format(time.RFC3339),
		"executive_summary":  data.ExecutiveSummary,
		"severity_breakdown": data.SeverityBreakdown,
		"rows_count":         len(data.Rows),
	}
	summaryBytes, _ := json.Marshal(summaryMap)

	if ext == "csv" {
		if err := writeCSVReport(data, filePath); err != nil {
			return "", "", "", err
		}
		return fileName, filePath, string(summaryBytes), nil
	}

	if err := writePDFReport(data, filePath); err != nil {
		return "", "", "", err
	}
	return fileName, filePath, string(summaryBytes), nil
}

func writeCSVReport(data *ReportData, filePath string) error {
	f, err := os.Create(filePath)
	if err != nil {
		return err
	}
	defer f.Close()

	w := csv.NewWriter(f)
	defer w.Flush()

	_ = w.Write([]string{"Project Title", data.ProjectTitle})
	_ = w.Write([]string{"Report Type", data.ReportType})
	_ = w.Write([]string{"Organization", data.OrganizationName})
	_ = w.Write([]string{"Generated At (UTC)", data.GeneratedAt.Format(time.RFC3339)})
	_ = w.Write([]string{"Generated By", data.GeneratedBy})
	_ = w.Write([]string{"Executive Summary", data.ExecutiveSummary})
	_ = w.Write([]string{})
	_ = w.Write([]string{"KEY METRIC", "VALUE"})
	for _, m := range data.KeyMetrics {
		_ = w.Write([]string{m[0], m[1]})
	}
	_ = w.Write([]string{})
	_ = w.Write([]string{"SEVERITY BREAKDOWN", "COUNT"})
	for _, k := range []string{"Critical", "High", "Medium", "Low", "None", "Unknown"} {
		_ = w.Write([]string{k, fmt.Sprintf("%d", data.SeverityBreakdown[k])})
	}
	_ = w.Write([]string{})
	_ = w.Write([]string{"FINDINGS / DETAILS"})
	_ = w.Write(data.Headers)
	for _, row := range data.Rows {
		_ = w.Write(row)
	}
	_ = w.Write([]string{})
	_ = w.Write([]string{"RECOMMENDED ACTIONS"})
	for idx, act := range data.RecommendedActions {
		_ = w.Write([]string{fmt.Sprintf("%d", idx+1), act})
	}
	return w.Error()
}

func writePDFReport(data *ReportData, filePath string) error {
	pdf := fpdf.New("P", "mm", "A4", "")
	pdf.SetMargins(14, 14, 14)
	pdf.SetAutoPageBreak(true, 16)
	pdf.AddPage()

	// Header Banner
	pdf.SetFillColor(11, 22, 44)
	pdf.Rect(14, 12, 182, 24, "F")
	pdf.SetTextColor(56, 189, 248)
	pdf.SetFont("Arial", "B", 15)
	pdf.SetXY(18, 16)
	pdf.Cell(174, 7, "CYBERGUARD X")
	pdf.SetTextColor(241, 245, 249)
	pdf.SetFont("Arial", "", 10)
	pdf.SetXY(18, 24)
	pdf.Cell(174, 6, data.ReportType+"  |  "+data.OrganizationName)

	pdf.SetTextColor(30, 41, 59)
	pdf.SetY(41)
	pdf.SetFont("Arial", "", 9)
	pdf.Cell(0, 5, fmt.Sprintf("Project: %s", data.ProjectTitle))
	pdf.Ln(5)
	pdf.Cell(0, 5, fmt.Sprintf("Generated: %s   |   Author: %s", data.GeneratedAt.Format("2006-01-02 15:04:05 UTC"), data.GeneratedBy))
	pdf.Ln(8)

	// Executive Summary
	pdfSectionHeader(pdf, "Executive Summary")
	pdf.SetFont("Arial", "", 9.5)
	pdf.SetTextColor(30, 41, 59)
	pdf.MultiCell(182, 5, data.ExecutiveSummary, "", "L", false)
	pdf.Ln(4)

	// Key Metrics
	pdfSectionHeader(pdf, "Key Security Metrics")
	pdf.SetFont("Arial", "", 9)
	for _, m := range data.KeyMetrics {
		pdf.SetFillColor(241, 245, 249)
		pdf.CellFormat(75, 6.5, " "+m[0], "1", 0, "L", true, 0, "")
		pdf.SetFillColor(255, 255, 255)
		pdf.CellFormat(107, 6.5, " "+m[1], "1", 1, "L", true, 0, "")
	}
	pdf.Ln(4)

	// Severity Breakdown
	pdfSectionHeader(pdf, "Vulnerability Severity Breakdown")
	pdf.SetFont("Arial", "B", 8.5)
	sevs := []string{"Critical", "High", "Medium", "Low", "None", "Unknown"}
	colW := 182.0 / float64(len(sevs))
	for _, s := range sevs {
		pdf.SetFillColor(226, 232, 240)
		pdf.CellFormat(colW, 6, s, "1", 0, "C", true, 0, "")
	}
	pdf.Ln(-1)
	pdf.SetFont("Arial", "", 9)
	for _, s := range sevs {
		pdf.CellFormat(colW, 6.5, fmt.Sprintf("%d", data.SeverityBreakdown[s]), "1", 0, "C", false, 0, "")
	}
	pdf.Ln(9)

	// Findings Table
	if len(data.Headers) > 0 {
		pdfSectionHeader(pdf, "Detailed Findings & Records")
		w := 182.0 / float64(len(data.Headers))
		pdf.SetFont("Arial", "B", 8)
		pdf.SetFillColor(15, 23, 42)
		pdf.SetTextColor(255, 255, 255)
		for _, h := range data.Headers {
			pdf.CellFormat(w, 6.5, truncateStr(h, 22), "1", 0, "L", true, 0, "")
		}
		pdf.Ln(-1)

		pdf.SetFont("Arial", "", 7.8)
		pdf.SetTextColor(30, 41, 59)
		for idx, row := range data.Rows {
			if idx%2 == 1 {
				pdf.SetFillColor(248, 250, 252)
			} else {
				pdf.SetFillColor(255, 255, 255)
			}
			for _, cell := range row {
				pdf.CellFormat(w, 6, truncateStr(cell, 24), "1", 0, "L", true, 0, "")
			}
			pdf.Ln(-1)
		}
		pdf.Ln(5)
	}

	// Recommended Actions
	pdfSectionHeader(pdf, "Recommended Actions")
	pdf.SetFont("Arial", "", 9)
	pdf.SetTextColor(30, 41, 59)
	for idx, act := range data.RecommendedActions {
		pdf.MultiCell(182, 5, fmt.Sprintf("%d. %s", idx+1, act), "", "L", false)
		pdf.Ln(1)
	}

	return pdf.OutputFileAndClose(filePath)
}

func pdfSectionHeader(pdf *fpdf.Fpdf, title string) {
	pdf.SetFont("Arial", "B", 11)
	pdf.SetTextColor(14, 116, 144)
	pdf.Cell(0, 7, title)
	pdf.Ln(6)
	pdf.SetDrawColor(203, 213, 225)
	pdf.Line(14, pdf.GetY(), 196, pdf.GetY())
	pdf.Ln(2)
}

func truncateStr(s string, max int) string {
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	if len(s) <= max {
		return s
	}
	if max <= 3 {
		return s[:max]
	}
	return s[:max-3] + "..."
}
