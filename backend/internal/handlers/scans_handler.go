package handlers

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"cyberguard-x/internal/imports"
	"cyberguard-x/internal/models"
	"cyberguard-x/internal/services"

	"github.com/gin-gonic/gin"
)

// ListScans returns scan history plus real local Nmap binary availability status.
func (h *Handler) ListScans(c *gin.Context) {
	var scans []models.Scan
	if err := h.DB.Order("created_at desc").Limit(50).Find(&scans).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to retrieve scan history"})
		return
	}

	nmapBin := h.getNmapBinary()
	_, err := exec.LookPath(nmapBin)
	nmapAvailable := h.Config.NmapEnabled && err == nil

	c.JSON(http.StatusOK, gin.H{
		"data":           scans,
		"nmap_available": nmapAvailable,
		"nmap_binary":    nmapBin,
		"nmap_guide":     "Install Nmap locally (or run via Docker Compose where Nmap is pre-installed) to execute authorised private-range discovery, or upload Nmap XML (-oX) / OpenVAS XML reports.",
	})
}

// ImportOrRunScan imports an Nmap XML / OpenVAS XML file OR runs an authorised private-network Nmap discovery scan.
func (h *Handler) ImportOrRunScan(c *gin.Context) {
	uid, uname, _ := currentUser(c)

	// Branch 1: Multipart XML scan report upload (Nmap -oX or Greenbone/OpenVAS XML)
	if fileHeader, err := c.FormFile("file"); err == nil {
		if fileHeader.Size > h.Config.MaxUploadBytes {
			c.JSON(http.StatusRequestEntityTooLarge, gin.H{"error": "Scan file exceeds upload limit"})
			return
		}
		f, err := fileHeader.Open()
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Failed to read uploaded scan file"})
			return
		}
		defer f.Close()

		scanKind := strings.ToLower(strings.TrimSpace(c.PostForm("scan_type")))
		if scanKind == "openvas" {
			parsed, err := imports.ParseOpenVASXML(f)
			if err != nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
				return
			}
			scan := models.Scan{
				Name:          "OpenVAS Report: " + filepath.Base(fileHeader.Filename),
				ScanType:      "OpenVAS",
				Target:        "Imported XML",
				Status:        "Completed",
				FindingsCount: len(parsed),
				ImportedBy:    uname,
				Summary:       fmt.Sprintf("Parsed %d findings from Greenbone/OpenVAS XML.", len(parsed)),
			}
			h.DB.Create(&scan)
			created := h.persistParsedVulnerabilities(parsed, "OpenVAS", scan.ID)
			scan.FindingsCount = created
			h.DB.Save(&scan)
			services.RecordAudit(h.DB, c, &uid, uname, "SCAN_IMPORT", "Scan", fmt.Sprintf("%d", scan.ID), scan.Summary, "Success")
			c.JSON(http.StatusCreated, gin.H{"scan": scan, "imported_count": created})
			return
		}

		// Default XML: Nmap -oX host discovery import
		hosts, err := imports.ParseNmapXML(f)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		added := h.upsertDiscoveredAssets(hosts)
		scan := models.Scan{
			Name:          "Nmap XML Import: " + filepath.Base(fileHeader.Filename),
			ScanType:      "Nmap",
			Target:        fmt.Sprintf("%d discovered hosts", len(hosts)),
			Status:        "Completed",
			FindingsCount: len(hosts),
			ImportedBy:    uname,
			Summary:       fmt.Sprintf("Imported %d live hosts (%d new assets added) from Nmap XML.", len(hosts), added),
		}
		h.DB.Create(&scan)
		services.RecordAudit(h.DB, c, &uid, uname, "SCAN_IMPORT", "Scan", fmt.Sprintf("%d", scan.ID), scan.Summary, "Success")
		c.JSON(http.StatusCreated, gin.H{"scan": scan, "hosts_discovered": len(hosts), "assets_added": added})
		return
	}

	// Branch 2: Authorised local Nmap execution against private/lab target
	var req struct {
		Target     string `json:"target" binding:"required"`
		Authorised bool   `json:"authorised"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Provide either a scan XML file upload or JSON {target, authorised}"})
		return
	}

	target := strings.TrimSpace(req.Target)
	if !req.Authorised {
		c.JSON(http.StatusForbidden, gin.H{"error": "Explicit authorisation confirmation is required before running network discovery"})
		return
	}
	if !services.ValidateScanTarget(target) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid IP, CIDR, or hostname target"})
		return
	}
	if services.IsPublicIPOrExternalTarget(target) {
		services.RecordAudit(h.DB, c, &uid, uname, "SCAN_BLOCKED", "Scan", target, "Blocked scan against public/external target "+target, "Denied")
		c.JSON(http.StatusForbidden, gin.H{"error": "Safety guardrail: authorised Nmap discovery is restricted to private/RFC1918/loopback lab targets only"})
		return
	}

	nmapBin := h.getNmapBinary()
	if !h.Config.NmapEnabled {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "Nmap scanning is disabled in configuration; import Nmap/OpenVAS XML instead."})
		return
	}
	if _, err := exec.LookPath(nmapBin); err != nil {
		scan := models.Scan{
			Name:       "Authorised Nmap Discovery (" + target + ")",
			ScanType:   "Nmap",
			Target:     target,
			Status:     "Unavailable",
			ImportedBy: uname,
			Summary:    "Nmap binary not installed on host PATH. Install Nmap or use Docker Compose, or import an Nmap XML report.",
		}
		h.DB.Create(&scan)
		c.JSON(http.StatusServiceUnavailable, gin.H{
			"error": "Nmap binary is not installed on this host. Install Nmap (https://nmap.org/download.html), run inside Docker Compose, or upload an Nmap XML (-oX) export.",
			"scan":  scan,
		})
		return
	}

	ctx, cancel := context.WithTimeout(c.Request.Context(), 45*time.Second)
	defer cancel()

	// Safe non-intrusive service/TCP connect discovery (-sT -Pn --top-ports 20 -oX -)
	cmd := exec.CommandContext(ctx, nmapBin, "-sT", "-Pn", "--top-ports", "20", "-oX", "-", target)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		scan := models.Scan{
			Name:       "Authorised Nmap Discovery (" + target + ")",
			ScanType:   "Nmap",
			Target:     target,
			Status:     "Failed",
			ImportedBy: uname,
			Summary:    fmt.Sprintf("Nmap execution failed: %v (%s)", err, strings.TrimSpace(stderr.String())),
		}
		h.DB.Create(&scan)
		c.JSON(http.StatusBadGateway, gin.H{"error": scan.Summary, "scan": scan})
		return
	}

	hosts, err := imports.ParseNmapXML(bytes.NewReader(stdout.Bytes()))
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to parse Nmap XML output: " + err.Error()})
		return
	}
	added := h.upsertDiscoveredAssets(hosts)
	scan := models.Scan{
		Name:          "Authorised Nmap Discovery (" + target + ")",
		ScanType:      "Nmap",
		Target:        target,
		Status:        "Completed",
		FindingsCount: len(hosts),
		ImportedBy:    uname,
		Summary:       fmt.Sprintf("Discovered %d live hosts (%d new assets added) via authorised Nmap discovery.", len(hosts), added),
	}
	h.DB.Create(&scan)
	services.RecordAudit(h.DB, c, &uid, uname, "NMAP_DISCOVERY", "Scan", fmt.Sprintf("%d", scan.ID), scan.Summary, "Success")
	c.JSON(http.StatusCreated, gin.H{"scan": scan, "hosts_discovered": len(hosts), "assets_added": added})
}

func (h *Handler) getNmapBinary() string {
	var setting models.PlatformSetting
	if err := h.DB.Where("key = ?", "nmap_binary_path").First(&setting).Error; err == nil && strings.TrimSpace(setting.Value) != "" {
		return strings.TrimSpace(setting.Value)
	}
	return "nmap"
}

func (h *Handler) upsertDiscoveredAssets(hosts []imports.NmapHost) int {
	added := 0
	for _, host := range hosts {
		var existing models.Asset
		if err := h.DB.Where("ip_or_hostname = ?", host.Address).First(&existing).Error; err == nil {
			continue
		}
		name := host.Hostname
		if name == "" {
			name = "discovered-" + host.Address
		}
		osName := host.OSName
		if osName == "" {
			osName = "Unknown"
		}
		desc := "Discovered via authorised Nmap scan."
		if len(host.Ports) > 0 {
			desc += " Open ports: " + strings.Join(host.Ports, ", ")
		}
		asset := models.Asset{
			Name:                name,
			IPOrHostname:        host.Address,
			AssetType:           "Server",
			OperatingSystem:     osName,
			Environment:         "Lab",
			BusinessCriticality: "Medium",
			IsAuthorisedLab:     !services.IsPublicIPOrExternalTarget(host.Address),
			Description:         desc,
		}
		if err := h.DB.Create(&asset).Error; err == nil {
			added++
		}
	}
	return added
}

func (h *Handler) persistParsedVulnerabilities(parsed []imports.ParsedVulnerability, sourceLabel string, scanID uint) int {
	var defaultAsset models.Asset
	hasDefault := h.DB.Order("id asc").First(&defaultAsset).Error == nil
	count := 0
	for _, item := range parsed {
		assetID := uint(0)
		if item.AssetTarget != "" {
			var matched models.Asset
			if err := h.DB.Where("LOWER(ip_or_hostname) = LOWER(?) OR LOWER(name) = LOWER(?)", item.AssetTarget, item.AssetTarget).First(&matched).Error; err == nil {
				assetID = matched.ID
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
		sid := scanID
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
			ScanID:                    &sid,
		}
		if err := h.DB.Create(&v).Error; err == nil {
			count++
		}
	}
	return count
}
