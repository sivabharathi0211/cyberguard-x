package handlers

import (
	"fmt"
	"net/http"
	"strings"

	"cyberguard-x/internal/models"
	"cyberguard-x/internal/services"
	"cyberguard-x/internal/simulations"

	"github.com/gin-gonic/gin"
)

type createSimulationRequest struct {
	Name                string `json:"name" binding:"required,min=3,max=160"`
	ScenarioType        string `json:"scenario_type" binding:"required"`
	AssetID             uint   `json:"asset_id" binding:"required"`
	AuthorisedConfirmed bool   `json:"authorised_confirmed"`
}

// ListSimulations returns all simulations, scenario catalog, and authorised lab assets.
func (h *Handler) ListSimulations(c *gin.Context) {
	var sims []models.Simulation
	query := h.DB.Preload("Asset").Order("created_at desc")
	if status := strings.TrimSpace(c.Query("status")); status != "" {
		query = query.Where("status = ?", status)
	}
	if err := query.Find(&sims).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to fetch simulations"})
		return
	}

	var labAssets []models.Asset
	h.DB.Where("is_authorised_lab = ?", true).Order("name asc").Find(&labAssets)

	c.JSON(http.StatusOK, gin.H{
		"data":              sims,
		"scenarios":         simulations.Catalog,
		"authorised_assets": labAssets,
		"safety_notice":     "Simulations are non-destructive synthetic telemetry exercises strictly confined to explicitly authorised lab assets. Results never represent real cyberattacks.",
	})
}

// CreateSimulation creates a validated safe simulation awaiting or ready for execution.
func (h *Handler) CreateSimulation(c *gin.Context) {
	var req createSimulationRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid simulation request: " + err.Error()})
		return
	}

	if _, ok := simulations.FindScenario(req.ScenarioType); !ok {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Unsupported simulation scenario type"})
		return
	}

	var asset models.Asset
	if err := h.DB.First(&asset, req.AssetID).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Target asset not found"})
		return
	}

	uid, uname, _ := currentUser(c)
	if err := simulations.ValidateSafetyGuardrails(&asset, req.AuthorisedConfirmed); err != nil {
		services.RecordAudit(h.DB, c, &uid, uname, "SIMULATION_BLOCKED", "Simulation", asset.Name, err.Error(), "Denied")
		c.JSON(http.StatusForbidden, gin.H{"error": err.Error()})
		return
	}

	sim := models.Simulation{
		TestID:              simulations.GenerateTestID(),
		Name:                strings.TrimSpace(req.Name),
		ScenarioType:        req.ScenarioType,
		AssetID:             asset.ID,
		AuthorisedConfirmed: true,
		ConfirmedBy:         uname,
		Status:              "Pending",
		IsSimulated:         true,
		ExecutionSummary:    "Queued for authorised synthetic execution.",
	}
	if err := h.DB.Create(&sim).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to create simulation"})
		return
	}
	h.DB.Preload("Asset").First(&sim, sim.ID)

	services.RecordAudit(h.DB, c, &uid, uname, "SIMULATION_CREATE", "Simulation", sim.TestID, "Created safe simulation "+sim.Name, "Success")
	c.JSON(http.StatusCreated, gin.H{"data": sim})
}

// RunSimulation executes safe synthetic simulation logic and generates a synthetic SecurityEvent.
func (h *Handler) RunSimulation(c *gin.Context) {
	var sim models.Simulation
	if err := h.DB.First(&sim, c.Param("id")).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Simulation not found"})
		return
	}

	var asset models.Asset
	if err := h.DB.First(&asset, sim.AssetID).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "Target asset no longer exists"})
		return
	}

	// Allow optional re-confirmation in run body
	var body struct {
		AuthorisedConfirmed *bool `json:"authorised_confirmed"`
	}
	_ = c.ShouldBindJSON(&body)
	if body.AuthorisedConfirmed != nil {
		sim.AuthorisedConfirmed = *body.AuthorisedConfirmed
	}

	uid, uname, _ := currentUser(c)
	event, err := simulations.ExecuteSafeSimulation(h.DB, &sim, &asset, uname)
	if err != nil {
		services.RecordAudit(h.DB, c, &uid, uname, "SIMULATION_RUN_BLOCKED", "Simulation", sim.TestID, err.Error(), "Denied")
		c.JSON(http.StatusForbidden, gin.H{"error": err.Error(), "simulation": sim})
		return
	}
	h.DB.Preload("Asset").First(&sim, sim.ID)

	services.RecordAudit(h.DB, c, &uid, uname, "SIMULATION_RUN", "Simulation", sim.TestID, fmt.Sprintf("Executed synthetic scenario '%s' on %s", sim.ScenarioType, asset.Name), "Success")
	c.JSON(http.StatusOK, gin.H{
		"message":         "Safe synthetic simulation completed (simulated telemetry only, not a real attack)",
		"simulation":      sim,
		"generated_event": event,
	})
}
