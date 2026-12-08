"""Pydantic schemas for authorized security validation jobs (M8)."""

from datetime import datetime
from typing import Literal
from pydantic import BaseModel, Field


ToolProfile = Literal["static_secret_and_pattern_check", "manifest_risk_audit"]


class ValidationTargetOut(BaseModel):
    """Allow-listed isolated local lab target."""

    target_name: str
    description: str
    scope: str


class ValidationJobCreateRequest(BaseModel):
    """Request a permission-gated validation job."""

    target_name: str = Field(min_length=2, max_length=120)
    tool_profile: ToolProfile
    authorization_confirmed: bool
    contact_email: str = Field(min_length=5, max_length=255)
    time_limit_seconds: int = Field(default=10, ge=1, le=15)
    justification: str = Field(default="Lab validation", max_length=500)


class ValidationDecisionRequest(BaseModel):
    """Approve or reject a pending validation job."""

    note: str = Field(default="", max_length=500)


class ValidationJobOut(BaseModel):
    """Serialized validation job with scope, approval, logs, and findings."""

    id: str
    project_id: str
    requested_by_id: str | None
    approved_by_id: str | None
    target_name: str
    approved_scope: str
    authorization_record: dict
    tool_profile: str
    status: str
    command_profile: str
    tool_version: str
    logs: str
    result_summary: dict
    started_at: datetime | None
    completed_at: datetime | None
    created_at: datetime
