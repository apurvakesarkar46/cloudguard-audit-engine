export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';

export interface User {
  id: string;
  email: string;
  full_name: string;
  role: string;
  is_demo: boolean;
  created_at: string;
  last_login_at: string | null;
}

export interface AuthResponse {
  access_token: string;
  token_type: string;
  expires_at: number;
  user: User;
}

export interface DemoStatus {
  demo_mode: boolean;
  demo_email: string | null;
  demo_password_hint: string | null;
  notice: string | null;
}

export interface EvidenceItem {
  field: string;
  observed: unknown;
  expected?: unknown;
}

export interface Finding {
  finding_id: string;
  fingerprint: string;
  rule_id: string;
  title: string;
  severity: Severity;
  status: string;
  provider: string;
  resource_id: string;
  resource_name: string;
  resource_type: string;
  region: string;
  category: string;
  description: string;
  rationale: string;
  evidence: EvidenceItem[];
  impact: string;
  remediation: string[];
  confidence: 'high' | 'medium' | 'low';
}

export interface EvaluationNote {
  rule_id: string;
  resource_id: string;
  resource_name: string;
  outcome: string;
  reason: string;
}

export interface AuditSummary {
  id: string;
  name: string;
  provider: string;
  account_id: string;
  source_type: string;
  source_filename: string | null;
  status: string;
  started_at: string;
  completed_at: string;
  resources_received: number;
  resources_evaluated: number;
  rules_evaluated: number;
  findings_count: number;
  no_finding_count: number;
  not_evaluated_count: number;
  error_count: number;
  severity_counts: Record<Severity, number>;
  warnings: string[];
  errors: string[];
}

export interface AuditDetail extends AuditSummary {
  findings: Finding[];
  evaluation_notes: EvaluationNote[];
  disclaimer: string;
}

export interface PaginatedAudits {
  items: AuditSummary[];
  total: number;
  page: number;
  page_size: number;
  total_pages: number;
}

export interface PaginatedFindings {
  items: Finding[];
  total: number;
  page: number;
  page_size: number;
  total_pages: number;
}

export interface RuleInfo {
  rule_id: string;
  title: string;
  category: string;
  severity: Severity;
  severity_rationale: string;
  description: string;
  applicable_resource_types: string[];
  required_fields: string[];
  enabled: boolean;
}

export interface AuditComparison {
  baseline: AuditSummary;
  current: AuditSummary;
  summary: {
    new: number;
    resolved: number;
    unchanged: number;
  };
  new_findings: Finding[];
  resolved_findings: Finding[];
  unchanged_findings: Finding[];
}

export interface ProviderStatus {
  provider: string;
  display_name: string;
  mode: string;
  configured: boolean;
  available: boolean;
  read_only: boolean;
  status_label: string;
  required_permissions: string[];
  notes: string;
}

export interface FixtureInfo {
  fixture_id: string;
  filename: string;
  provider: string;
  title: string;
  description: string;
  resource_count: number;
}

export interface DashboardMetrics {
  total_audits: number;
  total_resources_scanned: number;
  total_open_findings: number;
  critical_high_findings: number;
  severity_distribution: Record<Severity, number>;
  provider_breakdown: Record<string, number>;
  recent_audits: AuditSummary[];
  has_data: boolean;
}
