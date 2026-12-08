"""Pydantic schemas for risk policy, findings triage, remediation tasks, and scan diff."""

from datetime import datetime
from typing import Literal
from pydantic import BaseModel, Field


FindingStatus = Literal[
    "open",
    "in_progress",
    "resolved_pending_verify",
    "fixed",
    "accepted_risk",
    "false_positive",
]

RemediationStatus = Literal["open", "in_progress", "completed", "verified_closed"]


class FindingCommentOut(BaseModel):
    """Serialized analyst triage comment."""

    id: str
    finding_id: str
    author_id: str | None
    author_email: str | None = None
    body: str
    created_at: datetime


class RemediationTaskOut(BaseModel):
    """Serialized remediation task with owner, due date, and closure scan evidence."""

    id: str
    finding_id: str
    finding_title: str | None = None
    finding_priority: str | None = None
    finding_status: str | None = None
    assignee_id: str | None
    assignee_email: str | None = None
    title: str
    guidance: str
    due_date: datetime | None
    status: str
    resolution: str
    closed_scan_id: str | None
    created_at: datetime
    updated_at: datetime


class FindingOut(BaseModel):
    """Prioritized finding with explainable risk breakdown."""

    id: str
    project_id: str
    scan_id: str
    first_seen_scan_id: str | None
    component_id: str | None
    vulnerability_id: str | None
    package_name: str | None = None
    package_version: str | None = None
    ecosystem: str | None = None
    advisory_id: str | None = None
    finding_key: str
    finding_type: str
    title: str
    severity: str
    risk_score: float
    priority: str
    status: str
    assignee_id: str | None
    assignee_email: str | None = None
    triage_rationale: str
    accepted_risk_expires_at: datetime | None
    fixed_in_scan_id: str | None
    explanation: dict
    created_at: datetime
    updated_at: datetime


class FindingDetailOut(FindingOut):
    """Full finding detail including comments and remediation tasks."""

    comments: list[FindingCommentOut] = []
    remediation_tasks: list[RemediationTaskOut] = []


class FindingPage(BaseModel):
    """Paginated findings list with status & priority summary."""

    items: list[FindingOut]
    total: int
    limit: int
    offset: int
    summary: dict


class FindingUpdateRequest(BaseModel):
    """Analyst/owner triage update payload."""

    status: FindingStatus | None = None
    assignee_id: str | None = None
    triage_rationale: str | None = Field(default=None, max_length=2000)
    accepted_risk_expires_at: datetime | None = None


class FindingCommentCreateRequest(BaseModel):
    """Add a triage note to a finding."""

    body: str = Field(min_length=2, max_length=2000)


class RemediationTaskCreateRequest(BaseModel):
    """Create a remediation task linked to a finding."""

    title: str | None = Field(default=None, min_length=3, max_length=255)
    guidance: str | None = Field(default=None, max_length=2000)
    assignee_id: str | None = None
    due_date: datetime | None = None


class RemediationTaskUpdateRequest(BaseModel):
    """Update remediation task progress or resolution."""

    status: RemediationStatus | None = None
    assignee_id: str | None = None
    due_date: datetime | None = None
    resolution: str | None = Field(default=None, max_length=2000)


class RiskPolicyOut(BaseModel):
    """Active risk scoring policy weights."""

    name: str
    weights: dict[str, float]
    updated_at: datetime


class RiskPolicyUpdateRequest(BaseModel):
    """Update configurable risk scoring factor weights."""

    severity: float = Field(ge=0, le=100)
    exploit_evidence: float = Field(ge=0, le=100)
    exposure: float = Field(ge=0, le=100)
    reachability: float = Field(ge=0, le=100)
    criticality: float = Field(ge=0, le=100)
    confidence: float = Field(ge=0, le=100)


class ScanDiffOut(BaseModel):
    """Comparison of two scans showing component upgrades and vulnerability resolution."""

    project_id: str
    base_scan_id: str
    target_scan_id: str
    upgraded_components: list[dict]
    added_components: list[dict]
    removed_components: list[dict]
    fixed_findings: list[dict]
    persisting_findings: list[dict]
    new_findings: list[dict]
