package handlers

import (
	"strconv"
	"strings"

	"cyberguard-x/config"
	"cyberguard-x/internal/middleware"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

// Handler holds shared dependencies for all HTTP handlers.
type Handler struct {
	DB     *gorm.DB
	Config *config.Config
}

// NewHandler creates a new Handler instance.
func NewHandler(db *gorm.DB, cfg *config.Config) *Handler {
	return &Handler{DB: db, Config: cfg}
}

type paginationParams struct {
	Page   int
	Limit  int
	Offset int
	SortBy string
	Order  string
}

func parsePagination(c *gin.Context, defaultSort string, allowedSorts map[string]string) paginationParams {
	page, err := strconv.Atoi(c.DefaultQuery("page", "1"))
	if err != nil || page < 1 {
		page = 1
	}
	limit, err := strconv.Atoi(c.DefaultQuery("limit", "20"))
	if err != nil || limit < 1 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}

	sortKey := strings.TrimSpace(c.DefaultQuery("sort_by", defaultSort))
	col, ok := allowedSorts[sortKey]
	if !ok {
		col = allowedSorts[defaultSort]
		if col == "" {
			col = "id"
		}
	}

	order := "desc"
	if strings.EqualFold(c.Query("order"), "asc") {
		order = "asc"
	}

	return paginationParams{
		Page:   page,
		Limit:  limit,
		Offset: (page - 1) * limit,
		SortBy: col,
		Order:  order,
	}
}

func currentUser(c *gin.Context) (uint, string, string) {
	var uid uint
	var uname, role string
	if v, ok := c.Get(middleware.ContextUserID); ok {
		uid, _ = v.(uint)
	}
	if v, ok := c.Get(middleware.ContextUsername); ok {
		uname, _ = v.(string)
	}
	if v, ok := c.Get(middleware.ContextRole); ok {
		role, _ = v.(string)
	}
	return uid, uname, role
}
