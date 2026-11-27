package config

import (
	"log"
	"os"
	"strconv"
	"strings"

	"github.com/joho/godotenv"
)

// Config holds application configuration loaded from environment variables.
type Config struct {
	Port           string
	AppEnv         string
	DBPath         string
	JWTSecret      string
	JWTExpiryHours int
	AllowedOrigins []string
	UploadDir      string
	MaxUploadBytes int64
	NmapEnabled    bool
}

// Load reads .env (if present) and environment variables into Config.
func Load() *Config {
	_ = godotenv.Load()

	port := getEnv("PORT", "8080")
	appEnv := getEnv("APP_ENV", "development")
	dbPath := getEnv("DB_PATH", "./cyberguard.db")
	jwtSecret := getEnv("JWT_SECRET", "cyberguard-x-local-dev-secret-change-in-production")
	if jwtSecret == "cyberguard-x-local-dev-secret-change-in-production" {
		log.Println("[WARN] Using default JWT_SECRET; set JWT_SECRET in production.")
	}

	expiryHours := getEnvInt("JWT_EXPIRY_HOURS", 24)
	originsRaw := getEnv("ALLOWED_ORIGINS", "http://localhost:5173,http://localhost:3000,http://localhost:80,http://localhost")
	var origins []string
	for _, o := range strings.Split(originsRaw, ",") {
		if trimmed := strings.TrimSpace(o); trimmed != "" {
			origins = append(origins, trimmed)
		}
	}

	uploadDir := getEnv("UPLOAD_DIR", "./uploads")
	maxUploadMB := getEnvInt("MAX_UPLOAD_MB", 10)
	nmapEnabled := getEnvBool("NMAP_ENABLED", true)

	return &Config{
		Port:           port,
		AppEnv:         appEnv,
		DBPath:         dbPath,
		JWTSecret:      jwtSecret,
		JWTExpiryHours: expiryHours,
		AllowedOrigins: origins,
		UploadDir:      uploadDir,
		MaxUploadBytes: int64(maxUploadMB) * 1024 * 1024,
		NmapEnabled:    nmapEnabled,
	}
}

func getEnv(key, fallback string) string {
	if val := strings.TrimSpace(os.Getenv(key)); val != "" {
		return val
	}
	return fallback
}

func getEnvInt(key string, fallback int) int {
	if val := strings.TrimSpace(os.Getenv(key)); val != "" {
		if parsed, err := strconv.Atoi(val); err == nil && parsed > 0 {
			return parsed
		}
	}
	return fallback
}

func getEnvBool(key string, fallback bool) bool {
	if val := strings.TrimSpace(os.Getenv(key)); val != "" {
		return strings.EqualFold(val, "true") || val == "1"
	}
	return fallback
}
