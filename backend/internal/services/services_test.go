package services

import (
	"testing"

	"cyberguard-x/internal/models"
)

func floatPtr(v float64) *float64 { return &v }

func TestSeverityFromCVSS(t *testing.T) {
	tests := []struct {
		name     string
		score    *float64
		supplied string
		wantSev  string
		wantOK   bool
	}{
		{"Critical 9.8", floatPtr(9.8), "", "Critical", true},
		{"Critical boundary 9.0", floatPtr(9.0), "", "Critical", true},
		{"High 8.9", floatPtr(8.9), "", "High", true},
		{"High boundary 7.0", floatPtr(7.0), "", "High", true},
		{"Medium 5.5", floatPtr(5.5), "", "Medium", true},
		{"Medium boundary 4.0", floatPtr(4.0), "", "Medium", true},
		{"Low 3.9", floatPtr(3.9), "", "Low", true},
		{"Low boundary 0.1", floatPtr(0.1), "", "Low", true},
		{"Explicit zero CVSS", floatPtr(0.0), "", "None", true},
		{"Missing CVSS preserves manual severity", nil, "Medium", "Medium", true},
		{"Missing CVSS without manual severity", nil, "", "Unknown", true},
		{"Invalid CVSS > 10", floatPtr(10.5), "", "", false},
		{"Invalid CVSS < 0", floatPtr(-1.0), "", "", false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sev, ok := SeverityFromCVSS(tc.score, tc.supplied)
			if ok != tc.wantOK || sev != tc.wantSev {
				t.Fatalf("got (%q, %v), want (%q, %v)", sev, ok, tc.wantSev, tc.wantOK)
			}
		})
	}
}

func TestIPAndPublicGuardrailValidation(t *testing.T) {
	if !ValidateIPOrHostname("10.10.20.11") {
		t.Fatal("expected private IPv4 to be valid")
	}
	if !ValidateIPOrHostname("lab-auth-gateway.local") {
		t.Fatal("expected valid hostname")
	}
	if ValidateIPOrHostname("not a valid host!!") {
		t.Fatal("expected invalid hostname to fail")
	}

	if IsPublicIPOrExternalTarget("10.10.20.11") {
		t.Fatal("10.10.20.11 should be treated as private")
	}
	if IsPublicIPOrExternalTarget("192.168.1.50") {
		t.Fatal("192.168.1.50 should be treated as private")
	}
	if IsPublicIPOrExternalTarget("127.0.0.1") {
		t.Fatal("127.0.0.1 should be treated as loopback/non-public")
	}
	if !IsPublicIPOrExternalTarget("8.8.8.8") {
		t.Fatal("8.8.8.8 must be flagged as public IP")
	}
	if !IsPublicIPOrExternalTarget("example.com") {
		t.Fatal("example.com must be flagged as external domain")
	}
}

func TestCalculateAssetRiskScore(t *testing.T) {
	weights := DefaultRiskWeights()
	critAsset := models.Asset{
		ID:                  1,
		Name:                "prod-db",
		IPOrHostname:        "192.168.1.10",
		BusinessCriticality: "Critical",
	}

	openVulns := []models.Vulnerability{
		{ID: 1, AssetID: 1, CVSSScore: floatPtr(9.8), Severity: "Critical", Status: "Open"},
		{ID: 2, AssetID: 1, CVSSScore: floatPtr(7.5), Severity: "High", Status: "Open"},
	}
	riskOpen := CalculateAssetRisk(critAsset, openVulns, weights)
	if riskOpen.RiskPriorityScore < 70 {
		t.Fatalf("expected high risk score for open critical/high vulns, got %.1f", riskOpen.RiskPriorityScore)
	}

	resolvedVulns := []models.Vulnerability{
		{ID: 1, AssetID: 1, CVSSScore: floatPtr(9.8), Severity: "Critical", Status: "Resolved"},
		{ID: 2, AssetID: 1, CVSSScore: floatPtr(7.5), Severity: "High", Status: "Resolved"},
	}
	riskResolved := CalculateAssetRisk(critAsset, resolvedVulns, weights)
	if riskResolved.RiskPriorityScore != 0 {
		t.Fatalf("expected risk score 0 when all vulnerabilities are resolved, got %.1f", riskResolved.RiskPriorityScore)
	}
}
