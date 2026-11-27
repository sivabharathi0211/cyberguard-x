package services

import (
	"net"
	"regexp"
	"strings"
)

var hostnameRegex = regexp.MustCompile(`^([a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)*[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?$`)

// ValidateIPOrHostname verifies that the target string is a valid IPv4/IPv6 address or RFC-compliant hostname.
func ValidateIPOrHostname(target string) bool {
	t := strings.TrimSpace(target)
	if t == "" || len(t) > 255 {
		return false
	}
	if net.ParseIP(t) != nil {
		return true
	}
	return hostnameRegex.MatchString(t)
}

// ValidateScanTarget verifies a single IP, CIDR range, or hostname for authorised discovery.
func ValidateScanTarget(target string) bool {
	t := strings.TrimSpace(target)
	if t == "" || len(t) > 255 {
		return false
	}
	if _, _, err := net.ParseCIDR(t); err == nil {
		return true
	}
	return ValidateIPOrHostname(t)
}

// IsPublicIPOrExternalTarget returns true if the input is a routable public IP address or public CIDR.
// Used as a safety guardrail to block simulations and scans against external public targets.
func IsPublicIPOrExternalTarget(target string) bool {
	t := strings.TrimSpace(target)
	if t == "" {
		return true
	}

	// Check CIDR first
	if ip, _, err := net.ParseCIDR(t); err == nil {
		return isPublicIP(ip)
	}

	// Check plain IP
	if ip := net.ParseIP(t); ip != nil {
		return isPublicIP(ip)
	}

	// For hostnames: allow localhost and explicit internal/lab suffixes, block obvious public FQDNs
	lower := strings.ToLower(t)
	if lower == "localhost" || !strings.Contains(lower, ".") {
		return false
	}
	internalSuffixes := []string{".local", ".lab", ".internal", ".lan", ".corp", ".home", ".test", ".localhost"}
	for _, s := range internalSuffixes {
		if strings.HasSuffix(lower, s) {
			return false
		}
	}
	return true
}

func isPublicIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
		return false
	}
	// CGNAT 100.64.0.0/10
	if ip4 := ip.To4(); ip4 != nil {
		if ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127 {
			return false
		}
	}
	return true
}
