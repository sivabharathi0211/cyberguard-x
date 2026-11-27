package handlers

import (
	"net/http"
	"strings"
	"time"

	"cyberguard-x/internal/auth"
	"cyberguard-x/internal/models"
	"cyberguard-x/internal/services"

	"github.com/gin-gonic/gin"
)

type loginRequest struct {
	Username string `json:"username" binding:"required"`
	Password string `json:"password" binding:"required"`
}

type changePasswordRequest struct {
	CurrentPassword string `json:"current_password" binding:"required"`
	NewPassword     string `json:"new_password" binding:"required,min=8"`
}

type createUserRequest struct {
	Username string `json:"username" binding:"required,min=3,max=64"`
	Email    string `json:"email" binding:"required,email"`
	FullName string `json:"full_name" binding:"required"`
	Password string `json:"password" binding:"required,min=8"`
	Role     string `json:"role" binding:"required"`
}

// Login authenticates a user by username and password and issues a JWT.
func (h *Handler) Login(c *gin.Context) {
	var req loginRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Username and password are required"})
		return
	}

	username := strings.TrimSpace(req.Username)
	var user models.User
	if err := h.DB.Where("LOWER(username) = LOWER(?)", username).First(&user).Error; err != nil {
		services.RecordAudit(h.DB, c, nil, username, "LOGIN", "Auth", username, "Login failed: user not found", "Failure")
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid username or password"})
		return
	}

	if !user.Active {
		services.RecordAudit(h.DB, c, &user.ID, user.Username, "LOGIN", "Auth", user.Username, "Login denied: account disabled", "Denied")
		c.JSON(http.StatusForbidden, gin.H{"error": "User account is disabled"})
		return
	}

	if !auth.CheckPassword(user.PasswordHash, req.Password) {
		services.RecordAudit(h.DB, c, &user.ID, user.Username, "LOGIN", "Auth", user.Username, "Login failed: invalid password", "Failure")
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid username or password"})
		return
	}

	token, err := auth.GenerateToken(&user, h.Config.JWTSecret, h.Config.JWTExpiryHours)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to generate authentication token"})
		return
	}

	now := time.Now().UTC()
	user.LastLoginAt = &now
	_ = h.DB.Save(&user).Error

	services.RecordAudit(h.DB, c, &user.ID, user.Username, "LOGIN", "Auth", user.Username, "User authenticated via JWT", "Success")

	c.JSON(http.StatusOK, gin.H{
		"token": token,
		"user":  user,
	})
}

// Logout records an explicit user logout audit event.
func (h *Handler) Logout(c *gin.Context) {
	uid, uname, _ := currentUser(c)
	services.RecordAudit(h.DB, c, &uid, uname, "LOGOUT", "Auth", uname, "User logged out of CyberGuard X session", "Success")
	c.JSON(http.StatusOK, gin.H{"message": "Logged out successfully"})
}

// Me returns the currently authenticated user's profile.
func (h *Handler) Me(c *gin.Context) {
	uid, _, _ := currentUser(c)
	var user models.User
	if err := h.DB.First(&user, uid).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "User not found"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"user": user})
}

// ChangePassword updates the current user's password and clears MustChangePassword.
func (h *Handler) ChangePassword(c *gin.Context) {
	var req changePasswordRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Current password and a new password (min 8 characters) are required"})
		return
	}
	uid, uname, _ := currentUser(c)
	var user models.User
	if err := h.DB.First(&user, uid).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "User not found"})
		return
	}
	if !auth.CheckPassword(user.PasswordHash, req.CurrentPassword) {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Current password is incorrect"})
		return
	}
	hashed, err := auth.HashPassword(req.NewPassword)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	user.PasswordHash = hashed
	user.MustChangePassword = false
	if err := h.DB.Save(&user).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to update password"})
		return
	}

	services.RecordAudit(h.DB, c, &uid, uname, "PASSWORD_CHANGE", "User", uname, "User updated account password", "Success")
	c.JSON(http.StatusOK, gin.H{"message": "Password updated successfully", "user": user})
}

// ListUsers returns all users (Admin only).
func (h *Handler) ListUsers(c *gin.Context) {
	var users []models.User
	if err := h.DB.Order("id asc").Find(&users).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "Failed to load users"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"users": users})
}

// CreateUser creates a new RBAC user account (Admin only).
func (h *Handler) CreateUser(c *gin.Context) {
	var req createUserRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if req.Role != "Admin" && req.Role != "Security Analyst" && req.Role != "Viewer" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Role must be Admin, Security Analyst, or Viewer"})
		return
	}
	hashed, err := auth.HashPassword(req.Password)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	user := models.User{
		Username:     strings.TrimSpace(req.Username),
		Email:        strings.TrimSpace(req.Email),
		FullName:     strings.TrimSpace(req.FullName),
		PasswordHash: hashed,
		Role:         req.Role,
		Active:       true,
	}
	if err := h.DB.Create(&user).Error; err != nil {
		c.JSON(http.StatusConflict, gin.H{"error": "Username or email already exists"})
		return
	}
	uid, uname, _ := currentUser(c)
	services.RecordAudit(h.DB, c, &uid, uname, "USER_CREATE", "User", user.Username, "Created user with role "+user.Role, "Success")
	c.JSON(http.StatusCreated, gin.H{"user": user})
}
