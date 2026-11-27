package imports

import (
	"encoding/csv"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

// ParsedVulnerability represents a normalized vulnerability finding from CSV, JSON, OpenVAS, or Nmap.
type ParsedVulnerability struct {
	Title                     string
	CVEID                     string
	Description               string
	AssetTarget               string // IP or hostname to match or auto-create
	AssetName                 string
	CVSSScore                 *float64
	Severity                  string
	RemediationRecommendation string
	DetectionDate             time.Time
}

// ParsedSecurityEvent represents an imported SIEM/EDR sample security event for detection validation.
type ParsedSecurityEvent struct {
	TestID     string    `json:"test_id"`
	EventType  string    `json:"event_type"`
	Severity   string    `json:"severity"`
	AssetLabel string    `json:"asset"`
	Message    string    `json:"message"`
	Timestamp  time.Time `json:"timestamp"`
	RawPayload string    `json:"-"`
}

// ParseVulnerabilitiesCSV parses a CSV vulnerability export.
// Supported headers (case-insensitive): title, cve_id, description, asset, ip_or_hostname, cvss_score, severity, remediation
func ParseVulnerabilitiesCSV(r io.Reader) ([]ParsedVulnerability, error) {
	reader := csv.NewReader(r)
	reader.TrimLeadingSpace = true
	records, err := reader.ReadAll()
	if err != nil {
		return nil, fmt.Errorf("invalid CSV format: %w", err)
	}
	if len(records) < 2 {
		return nil, errors.New("CSV must contain a header row and at least one finding row")
	}

	colIndex := make(map[string]int)
	for idx, h := range records[0] {
		colIndex[strings.ToLower(strings.TrimSpace(h))] = idx
	}

	getField := func(row []string, names ...string) string {
		for _, n := range names {
			if idx, ok := colIndex[n]; ok && idx < len(row) {
				return strings.TrimSpace(row[idx])
			}
		}
		return ""
	}

	var results []ParsedVulnerability
	for i := 1; i < len(records); i++ {
		row := records[i]
		title := getField(row, "title", "name", "vulnerability")
		if title == "" {
			continue
		}
		var scorePtr *float64
		if rawCVSS := getField(row, "cvss_score", "cvss", "score"); rawCVSS != "" && !strings.EqualFold(rawCVSS, "n/a") {
			if val, err := strconv.ParseFloat(rawCVSS, 64); err == nil && val >= 0 && val <= 10 {
				scorePtr = &val
			}
		}
		detDate := parseFlexibleTime(getField(row, "detection_date", "detected_at", "date"))
		results = append(results, ParsedVulnerability{
			Title:                     title,
			CVEID:                     getField(row, "cve_id", "cve"),
			Description:               getField(row, "description", "summary"),
			AssetTarget:               getField(row, "ip_or_hostname", "asset", "host", "ip"),
			AssetName:                 getField(row, "asset_name", "hostname"),
			CVSSScore:                 scorePtr,
			Severity:                  getField(row, "severity"),
			RemediationRecommendation: getField(row, "remediation_recommendation", "remediation", "solution"),
			DetectionDate:             detDate,
		})
	}
	if len(results) == 0 {
		return nil, errors.New("no valid vulnerability records found in CSV")
	}
	return results, nil
}

type jsonVulnItem struct {
	Title                     string   `json:"title"`
	Name                      string   `json:"name"`
	CVEID                     string   `json:"cve_id"`
	CVE                       string   `json:"cve"`
	Description               string   `json:"description"`
	Asset                     string   `json:"asset"`
	IPOrHostname              string   `json:"ip_or_hostname"`
	Host                      string   `json:"host"`
	CVSSScore                 *float64 `json:"cvss_score"`
	CVSS                      *float64 `json:"cvss"`
	Severity                  string   `json:"severity"`
	RemediationRecommendation string   `json:"remediation_recommendation"`
	Remediation               string   `json:"remediation"`
	DetectionDate             string   `json:"detection_date"`
}

// ParseVulnerabilitiesJSON parses a JSON array or {"vulnerabilities": [...]} payload.
func ParseVulnerabilitiesJSON(r io.Reader) ([]ParsedVulnerability, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	var items []jsonVulnItem
	if err := json.Unmarshal(data, &items); err != nil {
		var wrapper struct {
			Vulnerabilities []jsonVulnItem `json:"vulnerabilities"`
			Findings        []jsonVulnItem `json:"findings"`
		}
		if err2 := json.Unmarshal(data, &wrapper); err2 != nil {
			return nil, fmt.Errorf("invalid JSON vulnerability format: %w", err)
		}
		if len(wrapper.Vulnerabilities) > 0 {
			items = wrapper.Vulnerabilities
		} else {
			items = wrapper.Findings
		}
	}

	var results []ParsedVulnerability
	for _, it := range items {
		title := firstNonEmpty(it.Title, it.Name)
		if title == "" {
			continue
		}
		score := it.CVSSScore
		if score == nil {
			score = it.CVSS
		}
		if score != nil && (*score < 0 || *score > 10) {
			score = nil
		}
		results = append(results, ParsedVulnerability{
			Title:                     title,
			CVEID:                     firstNonEmpty(it.CVEID, it.CVE),
			Description:               it.Description,
			AssetTarget:               firstNonEmpty(it.IPOrHostname, it.Asset, it.Host),
			CVSSScore:                 score,
			Severity:                  it.Severity,
			RemediationRecommendation: firstNonEmpty(it.RemediationRecommendation, it.Remediation),
			DetectionDate:             parseFlexibleTime(it.DetectionDate),
		})
	}
	if len(results) == 0 {
		return nil, errors.New("no valid vulnerability records found in JSON")
	}
	return results, nil
}

// OpenVAS XML structs
type openVASReport struct {
	XMLName xml.Name `xml:"report"`
	Results struct {
		Items []struct {
			Name        string `xml:"name"`
			Host        string `xml:"host"`
			Threat      string `xml:"threat"`
			Severity    string `xml:"severity"`
			Description string `xml:"description"`
			NVT         struct {
				Name     string `xml:"name"`
				CVSSBase string `xml:"cvss_base"`
				CVE      string `xml:"cve"`
				Solution string `xml:"solution"`
				Refs     struct {
					Ref []struct {
						Type string `xml:"type,attr"`
						ID   string `xml:"id,attr"`
					} `xml:"ref"`
				} `xml:"refs"`
			} `xml:"nvt"`
		} `xml:"result"`
	} `xml:"results"`
}

// ParseOpenVASXML parses standard Greenbone/OpenVAS XML report exports safely.
func ParseOpenVASXML(r io.Reader) ([]ParsedVulnerability, error) {
	decoder := xml.NewDecoder(r)
	var report openVASReport
	if err := decoder.Decode(&report); err != nil {
		return nil, fmt.Errorf("invalid Greenbone/OpenVAS XML report: %w", err)
	}

	var results []ParsedVulnerability
	for _, res := range report.Results.Items {
		title := firstNonEmpty(strings.TrimSpace(res.Name), strings.TrimSpace(res.NVT.Name))
		if title == "" {
			continue
		}
		cve := strings.TrimSpace(res.NVT.CVE)
		if cve == "" || strings.EqualFold(cve, "NOCVE") {
			for _, ref := range res.NVT.Refs.Ref {
				if strings.EqualFold(ref.Type, "cve") && ref.ID != "" {
					cve = ref.ID
					break
				}
			}
			if strings.EqualFold(cve, "NOCVE") {
				cve = ""
			}
		}

		var scorePtr *float64
		for _, raw := range []string{res.Severity, res.NVT.CVSSBase} {
			raw = strings.TrimSpace(raw)
			if raw == "" {
				continue
			}
			if val, err := strconv.ParseFloat(raw, 64); err == nil && val >= 0 && val <= 10 {
				scorePtr = &val
				break
			}
		}

		results = append(results, ParsedVulnerability{
			Title:                     title,
			CVEID:                     cve,
			Description:               strings.TrimSpace(res.Description),
			AssetTarget:               strings.TrimSpace(res.Host),
			CVSSScore:                 scorePtr,
			Severity:                  strings.TrimSpace(res.Threat),
			RemediationRecommendation: strings.TrimSpace(res.NVT.Solution),
			DetectionDate:             time.Now().UTC(),
		})
	}
	if len(results) == 0 {
		return nil, errors.New("no findings found in OpenVAS XML report")
	}
	return results, nil
}

// NmapHost represents discovered host and open ports from Nmap XML.
type NmapHost struct {
	Address  string
	Hostname string
	OSName   string
	Ports    []string
}

type nmapRunXML struct {
	Hosts []struct {
		Status struct {
			State string `xml:"state,attr"`
		} `xml:"status"`
		Addresses []struct {
			Addr     string `xml:"addr,attr"`
			AddrType string `xml:"addrtype,attr"`
		} `xml:"address"`
		Hostnames struct {
			Hostname []struct {
				Name string `xml:"name,attr"`
			} `xml:"hostname"`
		} `xml:"hostnames"`
		Ports struct {
			Port []struct {
				Protocol string `xml:"protocol,attr"`
				PortID   string `xml:"portid,attr"`
				State    struct {
					State string `xml:"state,attr"`
				} `xml:"state"`
				Service struct {
					Name    string `xml:"name,attr"`
					Product string `xml:"product,attr"`
					Version string `xml:"version,attr"`
				} `xml:"service"`
			} `xml:"port"`
		} `xml:"ports"`
		OS struct {
			OSMatch []struct {
				Name string `xml:"name,attr"`
			} `xml:"osmatch"`
		} `xml:"os"`
	} `xml:"host"`
}

// ParseNmapXML extracts discovered live hosts and open services from Nmap -oX output.
func ParseNmapXML(r io.Reader) ([]NmapHost, error) {
	var run nmapRunXML
	if err := xml.NewDecoder(r).Decode(&run); err != nil {
		return nil, fmt.Errorf("invalid Nmap XML output: %w", err)
	}
	var hosts []NmapHost
	for _, h := range run.Hosts {
		if h.Status.State != "" && h.Status.State != "up" {
			continue
		}
		var addr string
		for _, a := range h.Addresses {
			if a.AddrType == "ipv4" || addr == "" {
				addr = a.Addr
			}
		}
		if addr == "" {
			continue
		}
		hostname := ""
		if len(h.Hostnames.Hostname) > 0 {
			hostname = h.Hostnames.Hostname[0].Name
		}
		osName := ""
		if len(h.OS.OSMatch) > 0 {
			osName = h.OS.OSMatch[0].Name
		}
		var openPorts []string
		for _, p := range h.Ports.Port {
			if p.State.State == "open" {
				svc := strings.TrimSpace(strings.Join([]string{p.Service.Name, p.Service.Product, p.Service.Version}, " "))
				openPorts = append(openPorts, fmt.Sprintf("%s/%s (%s)", p.PortID, p.Protocol, svc))
			}
		}
		hosts = append(hosts, NmapHost{
			Address:  addr,
			Hostname: hostname,
			OSName:   osName,
			Ports:    openPorts,
		})
	}
	return hosts, nil
}

// ParseSecurityEventsCSV parses imported CSV security events for Detection Validation.
func ParseSecurityEventsCSV(r io.Reader) ([]ParsedSecurityEvent, error) {
	reader := csv.NewReader(r)
	reader.TrimLeadingSpace = true
	records, err := reader.ReadAll()
	if err != nil {
		return nil, fmt.Errorf("invalid CSV security events format: %w", err)
	}
	if len(records) < 2 {
		return nil, errors.New("CSV must contain headers and at least one security event row")
	}

	colIndex := make(map[string]int)
	for idx, h := range records[0] {
		colIndex[strings.ToLower(strings.TrimSpace(h))] = idx
	}
	getField := func(row []string, names ...string) string {
		for _, n := range names {
			if idx, ok := colIndex[n]; ok && idx < len(row) {
				return strings.TrimSpace(row[idx])
			}
		}
		return ""
	}

	var events []ParsedSecurityEvent
	for i := 1; i < len(records); i++ {
		row := records[i]
		eventType := getField(row, "event_type", "type", "rule_name", "alert")
		testID := getField(row, "test_id", "correlation_id")
		msg := getField(row, "message", "description", "details")
		if eventType == "" && testID == "" && msg == "" {
			continue
		}
		if eventType == "" {
			eventType = "IMPORTED_SIEM_EVENT"
		}
		rawBytes, _ := json.Marshal(map[string]string{
			"test_id":    testID,
			"event_type": eventType,
			"asset":      getField(row, "asset", "host", "ip_or_hostname"),
			"message":    msg,
		})
		events = append(events, ParsedSecurityEvent{
			TestID:     testID,
			EventType:  eventType,
			Severity:   firstNonEmpty(getField(row, "severity"), "Medium"),
			AssetLabel: getField(row, "asset", "host", "ip_or_hostname"),
			Message:    msg,
			Timestamp:  parseFlexibleTime(getField(row, "timestamp", "detected_at", "time")),
			RawPayload: string(rawBytes),
		})
	}
	if len(events) == 0 {
		return nil, errors.New("no valid security events found in CSV")
	}
	return events, nil
}

// ParseSecurityEventsJSON parses imported JSON security events (array or {"events": [...]}).
func ParseSecurityEventsJSON(r io.Reader) ([]ParsedSecurityEvent, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	type jsonEvent struct {
		TestID     string `json:"test_id"`
		EventType  string `json:"event_type"`
		Severity   string `json:"severity"`
		Asset      string `json:"asset"`
		AssetLabel string `json:"asset_label"`
		Host       string `json:"host"`
		Message    string `json:"message"`
		Timestamp  string `json:"timestamp"`
	}

	var rawItems []jsonEvent
	if err := json.Unmarshal(data, &rawItems); err != nil {
		var wrapper struct {
			Events []jsonEvent `json:"events"`
		}
		if err2 := json.Unmarshal(data, &wrapper); err2 != nil {
			return nil, fmt.Errorf("invalid JSON security events format: %w", err)
		}
		rawItems = wrapper.Events
	}

	var events []ParsedSecurityEvent
	for _, it := range rawItems {
		if it.EventType == "" && it.TestID == "" && it.Message == "" {
			continue
		}
		rawBytes, _ := json.Marshal(it)
		events = append(events, ParsedSecurityEvent{
			TestID:     strings.TrimSpace(it.TestID),
			EventType:  firstNonEmpty(strings.TrimSpace(it.EventType), "IMPORTED_SIEM_EVENT"),
			Severity:   firstNonEmpty(strings.TrimSpace(it.Severity), "Medium"),
			AssetLabel: firstNonEmpty(it.Asset, it.AssetLabel, it.Host),
			Message:    it.Message,
			Timestamp:  parseFlexibleTime(it.Timestamp),
			RawPayload: string(rawBytes),
		})
	}
	if len(events) == 0 {
		return nil, errors.New("no valid security events found in JSON")
	}
	return events, nil
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func parseFlexibleTime(s string) time.Time {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Now().UTC()
	}
	formats := []string{
		time.RFC3339,
		time.RFC3339Nano,
		"2006-01-02 15:04:05",
		"2006-01-02T15:04:05",
		"2006-01-02",
	}
	for _, f := range formats {
		if t, err := time.Parse(f, s); err == nil {
			return t.UTC()
		}
	}
	return time.Now().UTC()
}
