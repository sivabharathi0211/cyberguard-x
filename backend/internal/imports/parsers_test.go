package imports

import (
	"strings"
	"testing"
)

func TestParseVulnerabilitiesCSV(t *testing.T) {
	csvData := `title,cve_id,ip_or_hostname,cvss_score,severity,remediation
Apache Path Traversal,CVE-2021-41773,10.10.20.11,7.5,High,Upgrade Apache HTTPD
Manual Audit Note,,10.10.20.11,,Medium,Review config`

	parsed, err := ParseVulnerabilitiesCSV(strings.NewReader(csvData))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(parsed) != 2 {
		t.Fatalf("expected 2 records, got %d", len(parsed))
	}
	if parsed[0].CVSSScore == nil || *parsed[0].CVSSScore != 7.5 {
		t.Fatalf("expected CVSS 7.5 for first row")
	}
	if parsed[1].CVSSScore != nil {
		t.Fatalf("expected nil CVSS when missing in second row, got %v", *parsed[1].CVSSScore)
	}
}

func TestParseVulnerabilitiesJSON(t *testing.T) {
	jsonData := `{"vulnerabilities":[{"title":"Weak TLS Cipher","cve_id":"CVE-2023-48795","ip_or_hostname":"10.0.0.1","cvss_score":5.9,"remediation":"Disable CBC"}]}`
	parsed, err := ParseVulnerabilitiesJSON(strings.NewReader(jsonData))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(parsed) != 1 || parsed[0].CVEID != "CVE-2023-48795" {
		t.Fatalf("unexpected parsed result: %+v", parsed)
	}
}

func TestParseOpenVASXML(t *testing.T) {
	xmlData := `<?xml version="1.0"?>
<report>
  <results>
    <result>
      <name>OpenSSL Buffer Overflow</name>
      <host>10.10.20.11</host>
      <threat>Critical</threat>
      <severity>9.8</severity>
      <description>Critical TLS vulnerability</description>
      <nvt>
        <name>OpenSSL Buffer Overflow</name>
        <cvss_base>9.8</cvss_base>
        <cve>CVE-2022-3602</cve>
        <solution>Upgrade OpenSSL</solution>
      </nvt>
    </result>
  </results>
</report>`
	parsed, err := ParseOpenVASXML(strings.NewReader(xmlData))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(parsed) != 1 || parsed[0].CVSSScore == nil || *parsed[0].CVSSScore != 9.8 {
		t.Fatalf("unexpected OpenVAS parsed output: %+v", parsed)
	}
}

func TestParseNmapXML(t *testing.T) {
	xmlData := `<?xml version="1.0"?>
<nmaprun>
  <host>
    <status state="up"/>
    <address addr="10.10.20.11" addrtype="ipv4"/>
    <hostnames><hostname name="lab-gw.local"/></hostnames>
    <ports>
      <port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="8.9"/></port>
    </ports>
  </host>
</nmaprun>`
	hosts, err := ParseNmapXML(strings.NewReader(xmlData))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(hosts) != 1 || hosts[0].Address != "10.10.20.11" || len(hosts[0].Ports) != 1 {
		t.Fatalf("unexpected Nmap hosts: %+v", hosts)
	}
}

func TestParseSecurityEventsCSVAndJSON(t *testing.T) {
	csvEvents := `test_id,event_type,severity,asset,message,timestamp
SIM-2026-TEST1,SIEM_ALERT,High,10.10.20.11,Matched test rule,2026-11-27T10:00:00Z`
	ev1, err := ParseSecurityEventsCSV(strings.NewReader(csvEvents))
	if err != nil || len(ev1) != 1 || ev1[0].TestID != "SIM-2026-TEST1" {
		t.Fatalf("unexpected CSV security event parse: err=%v ev=%+v", err, ev1)
	}

	jsonEvents := `[{"test_id":"SIM-2026-TEST2","event_type":"EDR_PROC","severity":"Critical","asset":"172.16.40.14","message":"Triggered","timestamp":"2026-11-27T10:01:00Z"}]`
	ev2, err := ParseSecurityEventsJSON(strings.NewReader(jsonEvents))
	if err != nil || len(ev2) != 1 || ev2[0].TestID != "SIM-2026-TEST2" {
		t.Fatalf("unexpected JSON security event parse: err=%v ev=%+v", err, ev2)
	}
}
