export type Role = 'Admin' | 'Security Analyst' | 'Viewer';

export interface User {
  id: number;
  username: string;
  email: string;
  full_name: string;
  role: Role;
  must_change_password: boolean;
  is_demo_account: boolean;
  active: boolean;
  last_login_at?: string | null;
  created_at: string;
}

export interface Asset {
  id: number;
  name: string;
  ip_or_hostname: string;
  asset_type: 'Server' | 'Workstation' | 'Network Device' | 'Database' | 'Web Application' | 'Cloud Asset';
  operating_system: string;
  environment: string;
  owner: string;
  business_criticality: 'Critical' | 'High' | 'Medium' | 'Low';
  is_authorised_lab: boolean;
  description: string;
  vulnerability_count?: number;
  created_at: string;
  updated_at: string;
}

export interface Vulnerability {
  id: number;
  title: string;
  cve_id: string;
  description: string;
  asset_id: number;
  asset?: Asset;
  cvss_score: number | null;
  severity: 'Critical' | 'High' | 'Medium' | 'Low' | 'None' | 'Unknown';
  detection_date: string;
  remediation_recommendation: string;
  status: 'Open' | 'In Progress' | 'Resolved' | 'Accepted Risk';
  source: string;
  scan_id?: number | null;
  created_at: string;
  updated_at: string;
}

export interface Scan {
  id: number;
  name: string;
  scan_type: string;
  target: string;
  status: string;
  findings_count: number;
  imported_by: string;
  summary: string;
  created_at: string;
}

export interface Simulation {
  id: number;
  test_id: string;
  name: string;
  scenario_type: string;
  asset_id: number;
  asset?: Asset;
  authorised_confirmed: boolean;
  confirmed_by: string;
  status: 'Pending' | 'Completed' | 'Blocked';
  execution_summary: string;
  is_simulated: boolean;
  executed_at?: string | null;
  created_at: string;
}

export interface SimulationScenario {
  type: string;
  event_type: string;
  default_severity: string;
  description: string;
  validation_purpose: string;
}

export interface SecurityEvent {
  id: number;
  test_id: string;
  source: 'Simulation' | 'Imported';
  event_type: string;
  severity: string;
  asset_id?: number | null;
  asset_label: string;
  message: string;
  timestamp: string;
  raw_payload: string;
}

export interface DetectionResult {
  id: number;
  simulation_id: number;
  simulation?: Simulation;
  test_id: string;
  scenario_name: string;
  expected_event_type: string;
  detected: boolean;
  status: 'Detected' | 'Missed';
  matched_event_id?: number | null;
  simulation_timestamp: string;
  detection_timestamp?: string | null;
  detection_delay_seconds?: number | null;
  import_batch_name: string;
  notes: string;
  updated_at: string;
}

export interface RemediationTask {
  id: number;
  title: string;
  description: string;
  vulnerability_id?: number | null;
  vulnerability?: Vulnerability;
  asset_id?: number | null;
  asset?: Asset;
  assigned_to: string;
  due_date?: string | null;
  status: 'Open' | 'In Progress' | 'Resolved' | 'Accepted Risk';
  priority: string;
  notes: string;
  completed_at?: string | null;
  created_at: string;
  updated_at: string;
}

export interface ReportRecord {
  id: number;
  title: string;
  report_type: string;
  format: 'PDF' | 'CSV';
  generated_by_name: string;
  file_name: string;
  summary_json: string;
  created_at: string;
}

export interface AuditLog {
  id: number;
  username: string;
  action: string;
  resource: string;
  resource_id: string;
  details: string;
  result: string;
  ip_address: string;
  created_at: string;
}

export interface PlatformSetting {
  id: number;
  key: string;
  value: string;
  description: string;
  updated_at: string;
}

export interface AssetRiskSummary {
  asset_id: number;
  asset_name: string;
  ip_or_hostname: string;
  asset_type: string;
  business_criticality: string;
  total_vulnerabilities: number;
  open_vulnerabilities: number;
  critical_count: number;
  high_count: number;
  risk_priority_score: number;
  risk_tier: string;
}
