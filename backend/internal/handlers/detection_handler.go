package handlers

import (
	"fmt"
	"math"
	"net/http"
	"path/filepath"
	"strings"

	"cyberguard-x/internal/imports"
	"cyberguard-x/internal/models"
	"cyberguard-x/internal/services"

	"github.com/gin-gonic/gin"
)

// ListDetections returns detection validation history and imported/simulated security events.
func (h *Handler) ListDetections(c *gin.Context) {
	var results []models.DetectionResult
	query := h.DB.Preload("Simulation").Preload("Simulation.Asset").Order("updated_at desc")
	if status := strings.TrimSpace(c.Query("status")); status != "" {
		query = query.Where("status = ?", status)
	}
	query.Find(&results)

	var events []models.SecurityEvent
	h.DB.Order("timestamp desc").Limit(100).Find(&events)

	c.JSON(http.StatusOK, gin.H{
		"detections": results,
		"events":     events,
		"disclaimer": "Detection validation compares imported sample/SIEM security events against synthetic simulation Test IDs. CyberGuard X does not perform continuous live endpoint or network monitoring unless externally integrated.",
	})
}

// ImportDetectionEvents imports CSV or JSON security events and matches them against simulation Test IDs.
func (h *Handler) ImportDetectionEvents(c *gin.Context) {
	var parsedEvents []imports.ParsedSecurityEvent
	batchName := "manual-json-payload"

	if fileHeader, err := c.FormFile("file"); err == nil {
		if fileHeader.Size > h.Config.MaxUploadBytes {
			c.JSON(http.StatusRequestEntityTooLarge, gin.H{"error": "Uploaded event file exceeds size limit"})
			return
		}
		f, err := fileHeader.Open()
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Failed to open uploaded events file"})
			return
		}
		defer f.Close()

		batchName = filepath.Base(fileHeader.Filename)
		ext := strings.ToLower(filepath.Ext(batchName))
		switch ext {
		case ".csv":
			parsedEvents, err = imports.ParseSecurityEventsCSV(f)
		case ".json":
			parsedEvents, err = imports.ParseSecurityEventsJSON(f)
		default:
			c.JSON(http.StatusBadRequest, gin.H{"error": "Upload a .csv or .json security events file"})
			return
		}
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
	} else {
		var body struct {
			BatchName string                        `json:"batch_name"`
			Events    []imports.ParsedSecurityEvent `json:"events" binding:"required"`
		}
		if err := c.ShouldBindJSON(&body); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Provide a CSV/JSON file upload or JSON {events: [...]}"})
			return
		}
		if strings.TrimSpace(body.BatchName) != "" {
			batchName = strings.TrimSpace(body.BatchName)
		}
		parsedEvents = body.Events
	}

	importedCount := 0
	matchedCount := 0

	for _, pe := range parsedEvents {
		secEvent := models.SecurityEvent{
			TestID:     strings.TrimSpace(pe.TestID),
			Source:     "Imported",
			EventType:  pe.EventType,
			Severity:   pe.Severity,
			AssetLabel: pe.AssetLabel,
			Message:    pe.Message,
			Timestamp:  pe.Timestamp,
			RawPayload: pe.RawPayload,
		}
		if err := h.DB.Create(&secEvent).Error; err != nil {
			continue
		}
		importedCount++

		if secEvent.TestID == "" {
			continue
		}

		// Match against simulation by unique TestID
		var sim models.Simulation
		if err := h.DB.Where("LOWER(test_id) = LOWER(?)", secEvent.TestID).First(&sim).Error; err != nil {
			continue
		}

		var dr models.DetectionResult
		err := h.DB.Where("simulation_id = ?", sim.ID).First(&dr).Error
		simTS := sim.CreatedAt
		if sim.ExecutedAt != nil {
			simTS = *sim.ExecutedAt
		}
		if err != nil {
			dr = models.DetectionResult{
				SimulationID:        sim.ID,
				TestID:              sim.TestID,
				ScenarioName:        sim.Name,
				ExpectedEventType:   sim.ScenarioType,
				SimulationTimestamp: simTS,
			}
		}

		var delayPtr *float64
		if !secEvent.Timestamp.IsZero() && !simTS.IsZero() {
			delay := secEvent.Timestamp.Sub(simTS).Seconds()
			if delay < 0 {
				delay = 0
			}
			roundedDelay := math.Round(delay*10) / 10
			delayPtr = &roundedDelay
		}

		evtID := secEvent.ID
		detTS := secEvent.Timestamp
		dr.Detected = true
		dr.Status = "Detected"
		dr.MatchedEventID = &evtID
		dr.DetectionTimestamp = &detTS
		dr.DetectionDelaySeconds = delayPtr
		dr.ImportBatchName = batchName
		dr.Notes = fmt.Sprintf("Matched imported %s event (%s) from batch %s.", secEvent.Source, secEvent.EventType, batchName)

		if dr.ID == 0 {
			_ = h.DB.Create(&dr).Error
		} else {
			_ = h.DB.Save(&dr).Error
		}
		matchedCount++
	}

	uid, uname, _ := currentUser(c)
	services.RecordAudit(h.DB, c, &uid, uname, "DETECTION_IMPORT", "DetectionResult", batchName, fmt.Sprintf("Imported %d events (%d matched simulation Test IDs)", importedCount, matchedCount), "Success")

	c.JSON(http.StatusCreated, gin.H{
		"message":         fmt.Sprintf("Imported %d security events; matched %d simulation scenario(s)", importedCount, matchedCount),
		"imported_events": importedCount,
		"matched_count":   matchedCount,
	})
}

// GetDetectionAnalytics computes detection coverage rate, missed count, and average detection delay.
func (h *Handler) GetDetectionAnalytics(c *gin.Context) {
	var results []models.DetectionResult
	h.DB.Order("simulation_timestamp desc").Find(&results)

	total := len(results)
	detected := 0
	var delaySum float64
	var delaySamples int

	for _, r := range results {
		if r.Detected {
			detected++
			if r.DetectionDelaySeconds != nil {
				delaySum += *r.DetectionDelaySeconds
				delaySamples++
			}
		}
	}
	missed := total - detected
	rate := 0.0
	if total > 0 {
		rate = math.Round((float64(detected)/float64(total))*1000) / 10
	}
	var avgDelay *float64
	if delaySamples > 0 {
		v := math.Round((delaySum/float64(delaySamples))*10) / 10
		avgDelay = &v
	}

	c.JSON(http.StatusOK, gin.H{
		"total_scenarios":         total,
		"detected_scenarios":      detected,
		"missed_scenarios":        missed,
		"detection_rate_percent":  rate,
		"average_detection_delay": avgDelay,
		"history":                 results,
	})
}
