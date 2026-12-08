import type {
  AttestationOut,
  AttestationVerifyOut,
  AuditEventOut,
  ComponentPage,
  Criticality,
  DependencyGraphOut,
  EnrichmentResultOut,
  FindingCommentOut,
  FindingDetailOut,
  FindingOut,
  FindingPage,
  FindingStatus,
  MeResponse,
  ModelAssessmentOut,
  ModelEvaluationOut,
  NotificationFeedOut,
  OrganizationOut,
  PageResponse,
  ProjectMemberOut,
  ProjectOut,
  ProjectPostureOut,
  ProjectRole,
  QuantumExperimentOut,
  RemediationStatus,
  RemediationTaskOut,
  RiskPolicyOut,
  ScanDiffOut,
  ScanOut,
  TokenResponse,
  UserPublic,
  ValidationJobOut,
  ValidationTargetOut,
  VulnerabilityPage,
} from "./types";

const ACCESS_KEY = "chainshield_access_token";
const REFRESH_KEY = "chainshield_refresh_token";

export class ApiError extends Error {
  status: number;
  code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

export function getStoredTokens(): {
  accessToken: string | null;
  refreshToken: string | null;
} {
  return {
    accessToken: localStorage.getItem(ACCESS_KEY),
    refreshToken: localStorage.getItem(REFRESH_KEY),
  };
}

export function storeTokens(tokens: {
  access_token: string;
  refresh_token: string;
}): void {
  localStorage.setItem(ACCESS_KEY, tokens.access_token);
  localStorage.setItem(REFRESH_KEY, tokens.refresh_token);
}

export function clearTokens(): void {
  localStorage.removeItem(ACCESS_KEY);
  localStorage.removeItem(REFRESH_KEY);
}

async function parseError(res: Response): Promise<ApiError> {
  try {
    const body = await res.json();
    if (body?.error) {
      return new ApiError(
        res.status,
        body.error.code || "api_error",
        body.error.message || `Request failed (${res.status})`
      );
    }
  } catch {
    // Ignore non-JSON bodies
  }
  return new ApiError(res.status, "http_error", `HTTP ${res.status}`);
}

async function tryRefresh(): Promise<string | null> {
  const { refreshToken } = getStoredTokens();
  if (!refreshToken) return null;

  const res = await fetch("/api/v1/auth/refresh", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ refresh_token: refreshToken }),
  });
  if (!res.ok) {
    clearTokens();
    return null;
  }
  const data: TokenResponse = await res.json();
  storeTokens(data);
  return data.access_token;
}

async function apiFetch<T>(
  path: string,
  options: RequestInit = {},
  auth = true
): Promise<T> {
  const headers = new Headers(options.headers);
  if (
    options.body &&
    !(options.body instanceof FormData) &&
    !headers.has("Content-Type")
  ) {
    headers.set("Content-Type", "application/json");
  }

  if (auth) {
    const { accessToken } = getStoredTokens();
    if (accessToken) {
      headers.set("Authorization", `Bearer ${accessToken}`);
    }
  }

  let res = await fetch(path, { ...options, headers });

  if (auth && res.status === 401) {
    const refreshed = await tryRefresh();
    if (refreshed) {
      headers.set("Authorization", `Bearer ${refreshed}`);
      res = await fetch(path, { ...options, headers });
    }
  }

  if (!res.ok) {
    throw await parseError(res);
  }
  if (res.status === 204) {
    return undefined as T;
  }
  return res.json();
}

export const api = {
  register: async (payload: {
    email: string;
    full_name: string;
    password: string;
  }): Promise<TokenResponse> => {
    const data = await apiFetch<TokenResponse>(
      "/api/v1/auth/register",
      { method: "POST", body: JSON.stringify(payload) },
      false
    );
    storeTokens(data);
    return data;
  },

  login: async (payload: {
    email: string;
    password: string;
  }): Promise<TokenResponse> => {
    const data = await apiFetch<TokenResponse>(
      "/api/v1/auth/login",
      { method: "POST", body: JSON.stringify(payload) },
      false
    );
    storeTokens(data);
    return data;
  },

  logout: async (): Promise<void> => {
    const { refreshToken } = getStoredTokens();
    try {
      if (refreshToken) {
        await apiFetch<void>("/api/v1/auth/logout", {
          method: "POST",
          body: JSON.stringify({ refresh_token: refreshToken }),
        });
      }
    } finally {
      clearTokens();
    }
  },

  me: () => apiFetch<MeResponse>("/api/v1/me"),

  listOrganizations: () => apiFetch<OrganizationOut[]>("/api/v1/organizations"),

  createOrganization: (payload: { name: string; slug: string }) =>
    apiFetch<OrganizationOut>("/api/v1/organizations", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  listProjects: () => apiFetch<PageResponse<ProjectOut>>("/api/v1/projects"),

  createProject: (payload: {
    organization_id?: string;
    name: string;
    description: string;
    criticality: Criticality;
    ecosystems: string[];
    repo_url?: string | null;
    authorized_scope_note: string;
  }) =>
    apiFetch<ProjectOut>("/api/v1/projects", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  updateProject: (
    projectId: string,
    payload: {
      name?: string;
      description?: string;
      criticality?: Criticality;
      status?: "active" | "archived";
    }
  ) =>
    apiFetch<ProjectOut>(`/api/v1/projects/${projectId}`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    }),

  listMembers: (projectId: string) =>
    apiFetch<ProjectMemberOut[]>(`/api/v1/projects/${projectId}/members`),

  upsertMember: (
    projectId: string,
    payload: { email: string; role: ProjectRole }
  ) =>
    apiFetch<ProjectMemberOut>(`/api/v1/projects/${projectId}/members`, {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  removeMember: (projectId: string, userId: string) =>
    apiFetch<void>(`/api/v1/projects/${projectId}/members/${userId}`, {
      method: "DELETE",
    }),

  listProjectAudit: (projectId: string) =>
    apiFetch<PageResponse<AuditEventOut>>(
      `/api/v1/projects/${projectId}/audit-events`
    ),

  listUsersAdmin: () => apiFetch<PageResponse<UserPublic>>("/api/v1/users"),

  updateUserRole: (userId: string, global_role: "platform_admin" | "member") =>
    apiFetch<UserPublic>(`/api/v1/users/${userId}/role`, {
      method: "PATCH",
      body: JSON.stringify({ global_role }),
    }),

  updateUserStatus: (userId: string, status: "active" | "disabled") =>
    apiFetch<UserPublic>(`/api/v1/users/${userId}/status`, {
      method: "PATCH",
      body: JSON.stringify({ status }),
    }),

  listPlatformAudit: () =>
    apiFetch<PageResponse<AuditEventOut>>("/api/v1/admin/audit-events"),

  submitScan: (projectId: string, file: File) => {
    const form = new FormData();
    form.append("file", file);
    return apiFetch<ScanOut>(`/api/v1/projects/${projectId}/scans`, {
      method: "POST",
      body: form,
    });
  },

  listProjectScans: (projectId: string) =>
    apiFetch<PageResponse<ScanOut>>(`/api/v1/projects/${projectId}/scans`),

  getScan: (scanId: string) => apiFetch<ScanOut>(`/api/v1/scans/${scanId}`),

  listScanComponents: (
    scanId: string,
    params: {
      ecosystem?: string;
      direct_only?: string;
      resolution_status?: string;
      search?: string;
    } = {}
  ) => {
    const qs = new URLSearchParams();
    if (params.ecosystem) qs.set("ecosystem", params.ecosystem);
    if (params.direct_only === "true" || params.direct_only === "false") {
      qs.set("direct_only", params.direct_only);
    }
    if (params.resolution_status) {
      qs.set("resolution_status", params.resolution_status);
    }
    if (params.search) qs.set("search", params.search);
    const query = qs.toString();
    return apiFetch<ComponentPage>(
      `/api/v1/scans/${scanId}/components${query ? `?${query}` : ""}`
    );
  },

  getScanGraph: (scanId: string) =>
    apiFetch<DependencyGraphOut>(`/api/v1/scans/${scanId}/graph`),

  enrichScan: (scanId: string) =>
    apiFetch<EnrichmentResultOut>(`/api/v1/scans/${scanId}/enrich`, {
      method: "POST",
    }),

  listScanVulnerabilities: (
    scanId: string,
    params: { severity?: string; ecosystem?: string; search?: string } = {}
  ) => {
    const qs = new URLSearchParams();
    if (params.severity) qs.set("severity", params.severity);
    if (params.ecosystem) qs.set("ecosystem", params.ecosystem);
    if (params.search) qs.set("search", params.search);
    const query = qs.toString();
    return apiFetch<VulnerabilityPage>(
      `/api/v1/scans/${scanId}/vulnerabilities${query ? `?${query}` : ""}`
    );
  },

  listProjectFindings: (
    projectId: string,
    params: { status?: string; priority?: string; search?: string } = {}
  ) => {
    const qs = new URLSearchParams();
    if (params.status) qs.set("status", params.status);
    if (params.priority) qs.set("priority", params.priority);
    if (params.search) qs.set("search", params.search);
    const query = qs.toString();
    return apiFetch<FindingPage>(
      `/api/v1/projects/${projectId}/findings${query ? `?${query}` : ""}`
    );
  },

  getFindingDetail: (findingId: string) =>
    apiFetch<FindingDetailOut>(`/api/v1/findings/${findingId}`),

  updateFindingTriage: (
    findingId: string,
    payload: {
      status?: FindingStatus;
      assignee_id?: string | null;
      triage_rationale?: string;
      accepted_risk_expires_at?: string | null;
    }
  ) =>
    apiFetch<FindingOut>(`/api/v1/findings/${findingId}`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    }),

  addFindingComment: (findingId: string, body: string) =>
    apiFetch<FindingCommentOut>(`/api/v1/findings/${findingId}/comments`, {
      method: "POST",
      body: JSON.stringify({ body }),
    }),

  createRemediationTask: (
    findingId: string,
    payload: { title?: string; assignee_id?: string | null; due_date?: string | null }
  ) =>
    apiFetch<RemediationTaskOut>(`/api/v1/findings/${findingId}/remediation`, {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  listRemediationTasks: (projectId: string) =>
    apiFetch<RemediationTaskOut[]>(`/api/v1/projects/${projectId}/remediation`),

  updateRemediationTask: (
    taskId: string,
    payload: {
      status?: RemediationStatus;
      resolution?: string;
      assignee_id?: string | null;
      due_date?: string | null;
    }
  ) =>
    apiFetch<RemediationTaskOut>(`/api/v1/remediation/${taskId}`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    }),

  getScanDiff: (projectId: string, baseScanId: string, targetScanId: string) =>
    apiFetch<ScanDiffOut>(
      `/api/v1/projects/${projectId}/scan-diff?base_scan_id=${encodeURIComponent(baseScanId)}&target_scan_id=${encodeURIComponent(targetScanId)}`
    ),

  getRiskPolicy: () => apiFetch<RiskPolicyOut>("/api/v1/risk-policy"),

  updateRiskPolicy: (weights: Record<string, number>) =>
    apiFetch<RiskPolicyOut>("/api/v1/admin/risk-policy", {
      method: "PUT",
      body: JSON.stringify(weights),
    }),

  // Phase 5: ML Anomaly
  assessScanAnomalies: (scanId: string) =>
    apiFetch<ModelAssessmentOut[]>(`/api/v1/scans/${scanId}/anomaly-assess`, {
      method: "POST",
    }),

  listScanAnomalies: (scanId: string) =>
    apiFetch<ModelAssessmentOut[]>(`/api/v1/scans/${scanId}/anomalies`),

  reviewAnomaly: (
    assessmentId: string,
    payload: {
      review_status: "pending_review" | "confirmed_suspicious" | "benign_false_positive";
      review_note: string;
    }
  ) =>
    apiFetch<ModelAssessmentOut>(`/api/v1/anomalies/${assessmentId}/review`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    }),

  getMlEvaluation: () => apiFetch<ModelEvaluationOut>("/api/v1/ml/evaluation"),

  // Phase 6: Safe Validation
  listValidationTargets: () =>
    apiFetch<ValidationTargetOut[]>("/api/v1/validation-jobs/targets"),

  listValidationJobs: (projectId: string) =>
    apiFetch<ValidationJobOut[]>(`/api/v1/projects/${projectId}/validation-jobs`),

  requestValidationJob: (
    projectId: string,
    payload: {
      target_name: string;
      tool_profile: "static_secret_and_pattern_check" | "manifest_risk_audit";
      authorization_confirmed: boolean;
      contact_email: string;
      time_limit_seconds: number;
      justification: string;
    }
  ) =>
    apiFetch<ValidationJobOut>(`/api/v1/projects/${projectId}/validation-jobs`, {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  approveValidationJob: (jobId: string, note: string) =>
    apiFetch<ValidationJobOut>(`/api/v1/validation-jobs/${jobId}/approve`, {
      method: "POST",
      body: JSON.stringify({ note }),
    }),

  rejectValidationJob: (jobId: string, note: string) =>
    apiFetch<ValidationJobOut>(`/api/v1/validation-jobs/${jobId}/reject`, {
      method: "POST",
      body: JSON.stringify({ note }),
    }),

  // Phase 7: Integrity, PQC & Quantum Lab
  createAttestation: (
    projectId: string,
    payload: { scan_id: string; sign_with_pqc: boolean }
  ) =>
    apiFetch<AttestationOut>(`/api/v1/projects/${projectId}/attestations`, {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  listAttestations: (projectId: string) =>
    apiFetch<AttestationOut[]>(`/api/v1/projects/${projectId}/attestations`),

  verifyAttestation: (attestationId: string, tamperTestPayload?: string) =>
    apiFetch<AttestationVerifyOut>(`/api/v1/attestations/${attestationId}/verify`, {
      method: "POST",
      body:
        tamperTestPayload !== undefined
          ? JSON.stringify({ tamper_test_payload: tamperTestPayload })
          : undefined,
    }),

  runQuantumExperiment: (payload: {
    sample_count: number;
    shots: number;
    random_seed: number;
  }) =>
    apiFetch<QuantumExperimentOut>("/api/v1/quantum/experiments/run", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  listQuantumExperiments: () =>
    apiFetch<QuantumExperimentOut[]>("/api/v1/quantum/experiments"),

  // Phase 8: Posture, Notifications & Exports
  getProjectPosture: (projectId: string) =>
    apiFetch<ProjectPostureOut>(`/api/v1/projects/${projectId}/posture`),

  getNotifications: () => apiFetch<NotificationFeedOut>("/api/v1/notifications"),

  markAllNotificationsRead: () =>
    apiFetch<void>("/api/v1/notifications/read-all", { method: "POST" }),

  markNotificationRead: (id: string) =>
    apiFetch<void>(`/api/v1/notifications/${id}/read`, { method: "POST" }),

  downloadReport: async (
    projectId: string,
    format: "json" | "csv" | "pdf",
    projectName: string
  ): Promise<void> => {
    const { accessToken } = getStoredTokens();
    const res = await fetch(
      `/api/v1/projects/${projectId}/reports/export?format=${format}`,
      {
        headers: accessToken ? { Authorization: `Bearer ${accessToken}` } : {},
      }
    );
    if (!res.ok) throw await parseError(res);
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    const slug = projectName.toLowerCase().replace(/[^a-z0-9]+/g, "-") || "project";
    link.href = url;
    link.download = `chainshield-${slug}.${format}`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  },
};
