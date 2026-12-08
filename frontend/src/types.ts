export interface UserPublic {
  id: string;
  email: string;
  full_name: string;
  global_role: "platform_admin" | "member" | string;
  status: "active" | "disabled" | string;
  created_at: string;
}

export interface TokenResponse {
  access_token: string;
  refresh_token: string;
  token_type: string;
  expires_in: number;
  user: UserPublic;
}

export interface OrganizationOut {
  id: string;
  name: string;
  slug: string;
  created_at?: string;
}

export interface MembershipSummary {
  project_id: string;
  project_name: string;
  role: string;
}

export interface MeResponse {
  user: UserPublic;
  organizations: OrganizationOut[];
  project_memberships: MembershipSummary[];
}

export type ProjectRole = "project_owner" | "security_analyst" | "auditor";
export type Criticality = "low" | "medium" | "high" | "critical";

export interface ProjectOut {
  id: string;
  organization_id: string;
  name: string;
  description: string;
  owner_id: string;
  criticality: Criticality;
  ecosystems: string[];
  repo_url: string | null;
  authorized_scope_note: string;
  status: "active" | "archived";
  my_role: ProjectRole;
  created_at: string;
}

export interface ProjectMemberOut {
  user_id: string;
  email: string;
  full_name: string;
  role: ProjectRole;
  created_at: string;
}

export interface AuditEventOut {
  id: string;
  actor_id: string | null;
  actor_email: string | null;
  project_id: string | null;
  action: string;
  target_type: string;
  target_id: string;
  timestamp: string;
  outcome: "success" | "denied" | "failure" | string;
  metadata: Record<string, unknown>;
}

export interface PageResponse<T> {
  items: T[];
  total: number;
  limit: number;
  offset: number;
}

export interface ScanArtifactOut {
  id: string;
  original_filename: string;
  artifact_type: string;
  checksum: string;
  size: number;
  retention_until: string;
}

export interface ScanOut {
  id: string;
  project_id: string;
  input_type: string;
  input_hash: string;
  status: "queued" | "running" | "completed" | "failed" | string;
  parser_version: string;
  started_at: string | null;
  completed_at: string | null;
  created_at: string;
  error_message: string | null;
  scope: {
    filename?: string;
    detected_formats?: string[];
    source_files?: string[];
    component_count?: number;
    direct_count?: number;
    transitive_count?: number;
    unresolved_count?: number;
    warnings?: string[];
    vulnerability_count?: number;
    severity_counts?: Record<string, number>;
    unresolved_skipped_for_vuln?: number;
    enrichment_warnings?: string[];
    behavioral_signals?: Array<{
      file: string;
      rule_id: string;
      severity: string;
      category: string;
      line: number;
      detail: string;
    }>;
    behavioral_signal_count?: number;
  };
  artifacts: ScanArtifactOut[];
}

export interface ComponentOut {
  component_id: string;
  ecosystem: string;
  package_name: string;
  version: string;
  purl: string;
  direct_flag: boolean;
  depth: number;
  source_file: string;
  resolution_status: "resolved" | "unresolved" | string;
  license_id: string | null;
  raw_spec: string;
  metadata: Record<string, unknown>;
}

export interface ComponentPage extends PageResponse<ComponentOut> {
  summary: {
    component_count: number;
    direct_count: number;
    transitive_count: number;
    unresolved_count: number;
  };
}

export interface GraphNodeOut {
  id: string;
  ecosystem: string;
  package_name: string;
  version: string;
  purl: string;
  direct_flag: boolean;
  depth: number;
  resolution_status: string;
}

export interface GraphEdgeOut {
  parent_component_id: string | null;
  child_component_id: string;
  depth: number;
  direct_flag: boolean;
  source_file: string;
}

export interface DependencyGraphOut {
  scan_id: string;
  nodes: GraphNodeOut[];
  edges: GraphEdgeOut[];
}

export interface ComponentVulnerabilityOut {
  id: string;
  scan_id: string;
  component_id: string;
  ecosystem: string;
  package_name: string;
  installed_version: string;
  purl: string;
  direct_flag: boolean;
  depth: number;
  advisory_id: string;
  aliases: string[];
  source: string;
  source_attribution: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "UNKNOWN" | string;
  cvss_score: number | null;
  cvss_vector: string | null;
  cwe_ids: string[];
  summary: string;
  fixed_version: string | null;
  match_confidence: string;
  references: string[];
  retrieved_at: string;
  evidence: Record<string, unknown>;
}

export interface VulnerabilityPage extends PageResponse<ComponentVulnerabilityOut> {
  summary: {
    vulnerability_count: number;
    severity_counts: Record<string, number>;
    unresolved_skipped: number;
    warnings: string[];
  };
}

export interface EnrichmentResultOut {
  scan_id: string;
  matched_count: number;
  unresolved_skipped: number;
  severity_counts: Record<string, number>;
  warnings: string[];
}

export type FindingStatus =
  | "open"
  | "in_progress"
  | "resolved_pending_verify"
  | "fixed"
  | "accepted_risk"
  | "false_positive";

export type RemediationStatus =
  | "open"
  | "in_progress"
  | "completed"
  | "verified_closed";

export interface RiskFactorOut {
  factor: string;
  raw_score: number;
  weight_pct: number;
  contribution: number;
  evidence: string;
}

export interface FindingCommentOut {
  id: string;
  finding_id: string;
  author_id: string | null;
  author_email: string | null;
  body: string;
  created_at: string;
}

export interface RemediationTaskOut {
  id: string;
  finding_id: string;
  finding_title: string | null;
  finding_priority: string | null;
  finding_status: string | null;
  assignee_id: string | null;
  assignee_email: string | null;
  title: string;
  guidance: string;
  due_date: string | null;
  status: RemediationStatus;
  resolution: string;
  closed_scan_id: string | null;
  created_at: string;
  updated_at: string;
}

export interface FindingOut {
  id: string;
  project_id: string;
  scan_id: string;
  first_seen_scan_id: string | null;
  component_id: string | null;
  vulnerability_id: string | null;
  package_name: string | null;
  package_version: string | null;
  ecosystem: string | null;
  advisory_id: string | null;
  finding_key: string;
  finding_type: string;
  title: string;
  severity: string;
  risk_score: number;
  priority: "P1" | "P2" | "P3" | "P4" | string;
  status: FindingStatus;
  assignee_id: string | null;
  assignee_email: string | null;
  triage_rationale: string;
  accepted_risk_expires_at: string | null;
  fixed_in_scan_id: string | null;
  explanation: {
    score_0_to_100?: number;
    priority?: string;
    is_kev?: boolean;
    kev_details?: {
      cve_id?: string;
      vendor_project?: string;
      product?: string;
      vulnerability_name?: string;
      date_added?: string;
      known_ransomware_campaign_use?: string;
    } | null;
    factors?: RiskFactorOut[];
    recommended_action?: string;
    fixed_version?: string | null;
    disclaimer?: string;
    closure_verification?: {
      verified_in_scan_id: string;
      verified_at: string;
      reason: string;
    };
  };
  created_at: string;
  updated_at: string;
}

export interface FindingDetailOut extends FindingOut {
  comments: FindingCommentOut[];
  remediation_tasks: RemediationTaskOut[];
}

export interface FindingPage extends PageResponse<FindingOut> {
  summary: {
    total_findings: number;
    by_status: Record<string, number>;
    open_by_priority: Record<string, number>;
  };
}

export interface ScanDiffOut {
  project_id: string;
  base_scan_id: string;
  target_scan_id: string;
  upgraded_components: Array<{
    ecosystem: string;
    package_name: string;
    from_version: string;
    to_version: string;
  }>;
  added_components: Array<{
    ecosystem: string;
    package_name: string;
    version: string;
  }>;
  removed_components: Array<{
    ecosystem: string;
    package_name: string;
    version: string;
  }>;
  fixed_findings: Array<{
    key: string;
    package_name: string;
    advisory_id: string;
    severity: string;
  }>;
  persisting_findings: Array<{
    key: string;
    package_name: string;
    advisory_id: string;
    severity: string;
  }>;
  new_findings: Array<{
    key: string;
    package_name: string;
    advisory_id: string;
    severity: string;
  }>;
}

export interface RiskPolicyOut {
  name: string;
  weights: Record<string, number>;
  updated_at: string;
}

export interface ModelAssessmentOut {
  id: string;
  project_id: string;
  scan_id: string;
  component_id: string | null;
  finding_id: string | null;
  package_name: string;
  ecosystem: string;
  version: string;
  model_version: string;
  score: number;
  rule_score: number;
  confidence: number;
  review_status: "pending_review" | "confirmed_suspicious" | "benign_false_positive" | string;
  reviewer_id: string | null;
  review_note: string;
  available_features: string[];
  features: Record<string, number>;
  explanation: {
    logistic_probability?: number;
    isolation_forest_score?: number;
    rule_reasons?: string[];
    typosquat_target?: string | null;
    missing_registry_signals?: string[];
    top_feature_contributions?: Array<{
      feature: string;
      value: number;
      available: boolean;
      contribution: number;
    }>;
    advisory_disclaimer?: string;
  };
  created_at: string;
  updated_at: string;
}

export interface ModelEvaluationOut {
  model_version: string;
  dataset: {
    dataset_name: string;
    license: string;
    total_samples: number;
    train_samples: number;
    test_samples: number;
    positive_ratio: number;
    split_strategy: string;
    limitations: string;
  };
  models: Record<
    string,
    {
      precision: number;
      recall: number;
      f1: number;
      pr_auc: number;
      roc_auc: number;
      false_positive_rate: number;
      confusion_matrix: { tn: number; fp: number; fn: number; tp: number };
    }
  >;
  logistic_coefficients: Record<string, number>;
  random_forest_importances: Record<string, number>;
}

export interface ValidationTargetOut {
  target_name: string;
  description: string;
  scope: string;
}

export interface ValidationJobOut {
  id: string;
  project_id: string;
  requested_by_id: string | null;
  approved_by_id: string | null;
  target_name: string;
  approved_scope: string;
  authorization_record: Record<string, unknown>;
  tool_profile: string;
  status: string;
  command_profile: string;
  tool_version: string;
  logs: string;
  result_summary: {
    finding_count?: number;
    findings?: Array<{
      rule_id: string;
      severity: string;
      file: string;
      line: number;
      message: string;
    }>;
  };
  started_at: string | null;
  completed_at: string | null;
  created_at: string;
}

export interface SignatureRecordOut {
  id: string;
  algorithm: string;
  library_version: string;
  public_key_id: string;
  verification_status: string;
  test_vector_verified: boolean;
  created_at: string;
}

export interface AttestationOut {
  id: string;
  project_id: string;
  scan_id: string;
  digest_algorithm: string;
  digest: string;
  schema_version: string;
  ledger_mode: string;
  ledger_tx_id: string;
  chain_id: string;
  contract_address: string;
  metadata: Record<string, unknown>;
  signatures: SignatureRecordOut[];
  created_at: string;
}

export interface AttestationVerifyOut {
  attestation_id: string;
  recorded_digest: string;
  recomputed_digest: string;
  digest_matches: boolean;
  ledger_verified: boolean;
  pqc_signature_valid: boolean | null;
  overall_valid: boolean;
  notice: string;
}

export interface QuantumMetrics {
  accuracy: number;
  precision: number;
  recall: number;
  f1: number;
  pr_auc: number;
  runtime_ms: number;
}

export interface QuantumExperimentOut {
  id: string;
  dataset_name: string;
  feature_count: number;
  sample_count: number;
  encoding_method: string;
  ansatz_or_kernel: string;
  shots: number;
  backend_name: string;
  circuit_depth: number;
  random_seed: number;
  quantum_metrics: QuantumMetrics;
  classical_svm_metrics: QuantumMetrics;
  classical_rf_metrics: QuantumMetrics;
  limitations_note: string;
  created_at: string;
}

export interface NotificationOut {
  id: string;
  project_id: string | null;
  category: string;
  title: string;
  message: string;
  is_read: boolean;
  created_at: string;
}

export interface NotificationFeedOut {
  unread_count: number;
  items: NotificationOut[];
}

export interface ProjectPostureOut {
  project_id: string;
  scan_count: number;
  latest_scan: {
    id: string;
    status: string;
    filename?: string;
    component_count: number;
    vulnerability_count: number;
    created_at: string;
  } | null;
  total_findings: number;
  open_findings: number;
  fixed_findings: number;
  highest_open_risk: number;
  remediation_tasks: number;
  overdue_tasks: number;
  attestation_count: number;
  connectors: Array<{
    connector_name: string;
    status: string;
    last_success_at: string | null;
    last_error_at: string | null;
    last_error: string | null;
    cached_packages: number;
    stored_advisories: number;
  }>;
}
