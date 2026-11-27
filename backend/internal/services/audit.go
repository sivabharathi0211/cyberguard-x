package services

import (
	"cyberguard-x/internal/middleware"
	"cyberguard-x/internal/models"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

// RecordAudit writes an immutable audit log entry for security-sensitive actions.
func RecordAudit(db *gorm.DB, c *gin.Context, userID *uint, username, action, resource, resourceID, details, result string) {
	if db == nil {
		return
	}
	ip := "127.0.0.1"
	if c != nil {
		ip = c.ClientIP()
		if userID == nil {
			if uid, ok := c.Get(middleware.ContextUserID); ok {
				if id, okCast := uid.(uint); okCast {
					userID = &id
				}
			}
		}
		if username == "" {
			if uname, ok := c.Get(middleware.ContextUsername); ok {
				if s, okCast := uname.(string); okCast {
					username = s
				}
			}
		}
	}
	if username == "" {
		username = "system"
	}
	if result == "" {
		result = "Success"
	}

	entry := models.AuditLog{
		UserID:     userID,
		Username:   username,
		Action:     action,
		Resource:   resource,
		ResourceID: resourceID,
		Details:    details,
		Result:     result,
		IPAddress:  ip,
	}
	_ = db.Create(&entry).Error
}
