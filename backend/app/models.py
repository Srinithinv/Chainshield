"""Core relational data models for Phase 1 (users, organizations, projects, audit)."""

from datetime import datetime, timezone
import uuid
from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    JSON,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db import Base


def utc_now() -> datetime:
    """Return timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


def new_uuid() -> str:
    """Return a canonical UUID4 string primary key."""
    return str(uuid.uuid4())


class User(Base):
    """Registered platform user with Argon2id password hash and global role."""

    __tablename__ = "users"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    email: Mapped[str] = mapped_column(String(255), unique=True, index=True, nullable=False)
    full_name: Mapped[str] = mapped_column(String(120), nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    global_role: Mapped[str] = mapped_column(String(32), default="member", nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="active", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)

    memberships: Mapped[list["ProjectMember"]] = relationship(
        back_populates="user", cascade="all, delete-orphan"
    )
    refresh_tokens: Mapped[list["RefreshToken"]] = relationship(
        back_populates="user", cascade="all, delete-orphan"
    )


class RefreshToken(Base):
    """Hashed opaque refresh token record supporting rotation and reuse detection."""

    __tablename__ = "refresh_tokens"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=False
    )
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)

    user: Mapped["User"] = relationship(back_populates="refresh_tokens")


class Organization(Base):
    """Workspace or organization grouping projects."""

    __tablename__ = "organizations"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    slug: Mapped[str] = mapped_column(String(120), unique=True, index=True, nullable=False)
    settings_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)

    projects: Mapped[list["Project"]] = relationship(
        back_populates="organization", cascade="all, delete-orphan"
    )


class Project(Base):
    """Isolated software supply chain security project."""

    __tablename__ = "projects"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    organization_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("organizations.id", ondelete="CASCADE"), index=True, nullable=False
    )
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    owner_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="RESTRICT"), index=True, nullable=False
    )
    criticality: Mapped[str] = mapped_column(String(24), default="medium", nullable=False)
    ecosystem_config_json: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    repo_url: Mapped[str | None] = mapped_column(String(500), nullable=True)
    authorized_scope_note: Mapped[str] = mapped_column(Text, default="", nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="active", index=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)

    organization: Mapped["Organization"] = relationship(back_populates="projects")
    members: Mapped[list["ProjectMember"]] = relationship(
        back_populates="project", cascade="all, delete-orphan"
    )


class ProjectMember(Base):
    """Project-scoped role assignment enforcing isolation and RBAC."""

    __tablename__ = "project_members"
    __table_args__ = (
        UniqueConstraint("project_id", "user_id", name="uq_project_member"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    project_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("projects.id", ondelete="CASCADE"), index=True, nullable=False
    )
    user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=False
    )
    role: Mapped[str] = mapped_column(String(32), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)

    project: Mapped["Project"] = relationship(back_populates="members")
    user: Mapped["User"] = relationship(back_populates="memberships")


class AuditEvent(Base):
    """Append-only security and governance audit log entry."""

    __tablename__ = "audit_events"
    __table_args__ = (
        Index("ix_audit_project_timestamp", "project_id", "timestamp"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    actor_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), index=True, nullable=True
    )
    project_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("projects.id", ondelete="SET NULL"), index=True, nullable=True
    )
    action: Mapped[str] = mapped_column(String(80), index=True, nullable=False)
    target_type: Mapped[str] = mapped_column(String(64), nullable=False)
    target_id: Mapped[str] = mapped_column(String(64), nullable=False)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, index=True, nullable=False)
    outcome: Mapped[str] = mapped_column(String(24), nullable=False)
    metadata_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)


class Scan(Base):
    """Submitted dependency/SBOM scan job for a project."""

    __tablename__ = "scans"
    __table_args__ = (
        UniqueConstraint("project_id", "idempotency_key", name="uq_scan_idempotency"),
        Index("ix_scans_project_status", "project_id", "status"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    project_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("projects.id", ondelete="CASCADE"), index=True, nullable=False
    )
    created_by_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    input_type: Mapped[str] = mapped_column(String(24), nullable=False)
    input_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    idempotency_key: Mapped[str | None] = mapped_column(String(120), nullable=True)
    status: Mapped[str] = mapped_column(String(24), default="queued", index=True, nullable=False)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    parser_version: Mapped[str] = mapped_column(String(64), default="chainshield-parser/0.2.0", nullable=False)
    scope_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, index=True, nullable=False)

    artifacts: Mapped[list["ScanArtifact"]] = relationship(
        back_populates="scan", cascade="all, delete-orphan"
    )
    scan_components: Mapped[list["ScanComponent"]] = relationship(
        back_populates="scan", cascade="all, delete-orphan"
    )
    edges: Mapped[list["DependencyEdge"]] = relationship(
        back_populates="scan", cascade="all, delete-orphan"
    )


class ScanArtifact(Base):
    """Stored uploaded file metadata pointing to protected local object storage."""

    __tablename__ = "scan_artifacts"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    scan_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("scans.id", ondelete="CASCADE"), index=True, nullable=False
    )
    object_key: Mapped[str] = mapped_column(String(500), nullable=False)
    original_filename: Mapped[str] = mapped_column(String(255), nullable=False)
    artifact_type: Mapped[str] = mapped_column(String(32), nullable=False)
    checksum: Mapped[str] = mapped_column(String(64), nullable=False)
    size: Mapped[int] = mapped_column(Integer, nullable=False)
    retention_until: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)

    scan: Mapped["Scan"] = relationship(back_populates="artifacts")


class Component(Base):
    """Normalized software component identity (ecosystem, name, version, purl)."""

    __tablename__ = "components"
    __table_args__ = (
        UniqueConstraint("ecosystem", "package_name", "version", name="uq_component_identity"),
        Index("ix_components_eco_name", "ecosystem", "package_name"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    ecosystem: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    package_name: Mapped[str] = mapped_column(String(255), index=True, nullable=False)
    version: Mapped[str] = mapped_column(String(128), nullable=False)
    purl: Mapped[str] = mapped_column(String(500), index=True, nullable=False)
    metadata_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)


class ScanComponent(Base):
    """Per-scan membership of a normalized component with resolution & depth context."""

    __tablename__ = "scan_components"
    __table_args__ = (
        UniqueConstraint("scan_id", "component_id", "source_file", name="uq_scan_component_source"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    scan_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("scans.id", ondelete="CASCADE"), index=True, nullable=False
    )
    component_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("components.id", ondelete="CASCADE"), index=True, nullable=False
    )
    direct_flag: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    depth: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    source_file: Mapped[str] = mapped_column(String(255), nullable=False)
    resolution_status: Mapped[str] = mapped_column(String(24), default="resolved", nullable=False)
    license_id: Mapped[str | None] = mapped_column(String(120), nullable=True)
    raw_spec: Mapped[str] = mapped_column(String(255), default="", nullable=False)

    scan: Mapped["Scan"] = relationship(back_populates="scan_components")
    component: Mapped["Component"] = relationship()


class DependencyEdge(Base):
    """Directed parent -> child dependency edge within a scan."""

    __tablename__ = "dependency_edges"
    __table_args__ = (
        Index("ix_edges_scan_parent", "scan_id", "parent_component_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    scan_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("scans.id", ondelete="CASCADE"), index=True, nullable=False
    )
    parent_component_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("components.id", ondelete="CASCADE"), nullable=True
    )
    child_component_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("components.id", ondelete="CASCADE"), nullable=False
    )
    depth: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    direct_flag: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    source_file: Mapped[str] = mapped_column(String(255), nullable=False)

    scan: Mapped["Scan"] = relationship(back_populates="edges")


class Vulnerability(Base):
    """Normalized vulnerability advisory record from OSV or curated local feed."""

    __tablename__ = "vulnerabilities"
    __table_args__ = (
        UniqueConstraint("source", "advisory_id", name="uq_vuln_source_advisory"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    source: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    advisory_id: Mapped[str] = mapped_column(String(80), index=True, nullable=False)
    aliases_json: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    summary: Mapped[str] = mapped_column(Text, default="", nullable=False)
    severity: Mapped[str] = mapped_column(String(24), default="UNKNOWN", index=True, nullable=False)
    cvss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    cvss_vector: Mapped[str | None] = mapped_column(String(120), nullable=True)
    cwe_ids_json: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    affected_ranges_json: Mapped[list[dict]] = mapped_column(JSON, default=list, nullable=False)
    references_json: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    modified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    retrieved_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)


class ComponentVulnerability(Base):
    """Matched vulnerability finding for a specific component inside a scan."""

    __tablename__ = "component_vulnerabilities"
    __table_args__ = (
        UniqueConstraint("scan_id", "component_id", "vulnerability_id", name="uq_scan_comp_vuln"),
        Index("ix_comp_vuln_scan_comp", "scan_id", "component_id"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    scan_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("scans.id", ondelete="CASCADE"), index=True, nullable=False
    )
    component_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("components.id", ondelete="CASCADE"), index=True, nullable=False
    )
    vulnerability_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("vulnerabilities.id", ondelete="CASCADE"), index=True, nullable=False
    )
    match_confidence: Mapped[str] = mapped_column(String(24), default="high", nullable=False)
    source_attribution: Mapped[str] = mapped_column(String(64), default="osv", nullable=False)
    fixed_version: Mapped[str | None] = mapped_column(String(128), nullable=True)
    evidence_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)

    component: Mapped["Component"] = relationship()
    vulnerability: Mapped["Vulnerability"] = relationship()


class AdvisoryCache(Base):
    """Cached package advisory lookup results to respect connector rate limits."""

    __tablename__ = "advisory_cache"

    cache_key: Mapped[str] = mapped_column(String(320), primary_key=True)
    source: Mapped[str] = mapped_column(String(32), nullable=False)
    advisory_ids_json: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    fetched_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True, nullable=False)


class ConnectorState(Base):
    """Health and sync telemetry for external vulnerability connectors."""

    __tablename__ = "connector_states"

    connector_name: Mapped[str] = mapped_column(String(64), primary_key=True)
    status: Mapped[str] = mapped_column(String(24), default="unknown", nullable=False)
    last_success_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)


class RiskPolicy(Base):
    """Configurable contextual risk scoring weights (M7 / M14)."""

    __tablename__ = "risk_policies"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    name: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    weights_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)


class Finding(Base):
    """Project-scoped prioritized security finding tracked across scans."""

    __tablename__ = "findings"
    __table_args__ = (
        UniqueConstraint("project_id", "finding_key", name="uq_project_finding_key"),
        Index("ix_findings_project_status_risk", "project_id", "status", "risk_score"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    project_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("projects.id", ondelete="CASCADE"), index=True, nullable=False
    )
    scan_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("scans.id", ondelete="CASCADE"), index=True, nullable=False
    )
    first_seen_scan_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("scans.id", ondelete="SET NULL"), nullable=True
    )
    component_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("components.id", ondelete="SET NULL"), index=True, nullable=True
    )
    vulnerability_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("vulnerabilities.id", ondelete="SET NULL"), index=True, nullable=True
    )
    finding_key: Mapped[str] = mapped_column(String(320), index=True, nullable=False)
    finding_type: Mapped[str] = mapped_column(String(32), default="vulnerability", nullable=False)
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    severity: Mapped[str] = mapped_column(String(24), default="MEDIUM", index=True, nullable=False)
    risk_score: Mapped[float] = mapped_column(Float, default=0.0, index=True, nullable=False)
    priority: Mapped[str] = mapped_column(String(8), default="P3", index=True, nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="open", index=True, nullable=False)
    assignee_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), index=True, nullable=True
    )
    triage_rationale: Mapped[str] = mapped_column(Text, default="", nullable=False)
    accepted_risk_expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    fixed_in_scan_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("scans.id", ondelete="SET NULL"), nullable=True
    )
    explanation_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)

    component: Mapped["Component | None"] = relationship()
    vulnerability: Mapped["Vulnerability | None"] = relationship()
    comments: Mapped[list["FindingComment"]] = relationship(
        back_populates="finding", cascade="all, delete-orphan"
    )
    remediation_tasks: Mapped[list["RemediationTask"]] = relationship(
        back_populates="finding", cascade="all, delete-orphan"
    )


class FindingComment(Base):
    """Analyst triage note attached to a finding."""

    __tablename__ = "finding_comments"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    finding_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("findings.id", ondelete="CASCADE"), index=True, nullable=False
    )
    author_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    body: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)

    finding: Mapped["Finding"] = relationship(back_populates="comments")


class RemediationTask(Base):
    """Actionable remediation item with owner, due date, and re-scan closure evidence."""

    __tablename__ = "remediation_tasks"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    finding_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("findings.id", ondelete="CASCADE"), index=True, nullable=False
    )
    assignee_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), index=True, nullable=True
    )
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    guidance: Mapped[str] = mapped_column(Text, default="", nullable=False)
    due_date: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    status: Mapped[str] = mapped_column(String(32), default="open", index=True, nullable=False)
    resolution: Mapped[str] = mapped_column(Text, default="", nullable=False)
    closed_scan_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("scans.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)

    finding: Mapped["Finding"] = relationship(back_populates="remediation_tasks")


class ModelAssessment(Base):
    """Advisory ML package reputation / anomaly score with feature transparency (M6)."""

    __tablename__ = "model_assessments"
    __table_args__ = (
        Index("ix_model_assess_scan_score", "scan_id", "score"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    project_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("projects.id", ondelete="CASCADE"), index=True, nullable=False
    )
    scan_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("scans.id", ondelete="CASCADE"), index=True, nullable=False
    )
    component_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("components.id", ondelete="SET NULL"), nullable=True
    )
    finding_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("findings.id", ondelete="SET NULL"), nullable=True
    )
    package_name: Mapped[str] = mapped_column(String(255), nullable=False)
    ecosystem: Mapped[str] = mapped_column(String(32), nullable=False)
    version: Mapped[str] = mapped_column(String(128), nullable=False)
    model_version: Mapped[str] = mapped_column(String(64), nullable=False)
    feature_snapshot_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    available_features_json: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    score: Mapped[float] = mapped_column(Float, nullable=False)
    rule_score: Mapped[float] = mapped_column(Float, nullable=False)
    confidence: Mapped[float] = mapped_column(Float, nullable=False)
    review_status: Mapped[str] = mapped_column(String(32), default="pending_review", nullable=False)
    reviewer_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    review_note: Mapped[str] = mapped_column(Text, default="", nullable=False)
    explanation_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)


class ValidationJob(Base):
    """Permission-gated, allow-listed isolated validation run (M8)."""

    __tablename__ = "validation_jobs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    project_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("projects.id", ondelete="CASCADE"), index=True, nullable=False
    )
    requested_by_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    approved_by_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    target_name: Mapped[str] = mapped_column(String(120), nullable=False)
    approved_scope: Mapped[str] = mapped_column(String(255), nullable=False)
    authorization_record: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    tool_profile: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="pending_approval", index=True, nullable=False)
    command_profile: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    tool_version: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    logs: Mapped[str] = mapped_column(Text, default="", nullable=False)
    result_summary_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)


class Attestation(Base):
    """Canonical off-chain report digest and optional blockchain anchor record (M11)."""

    __tablename__ = "attestations"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    project_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("projects.id", ondelete="CASCADE"), index=True, nullable=False
    )
    scan_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("scans.id", ondelete="CASCADE"), index=True, nullable=False
    )
    created_by_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    report_object_key: Mapped[str] = mapped_column(String(500), nullable=False)
    digest_algorithm: Mapped[str] = mapped_column(String(24), default="SHA-256", nullable=False)
    digest: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    schema_version: Mapped[str] = mapped_column(String(24), default="1.0", nullable=False)
    ledger_mode: Mapped[str] = mapped_column(String(48), nullable=False)
    ledger_tx_id: Mapped[str] = mapped_column(String(128), nullable=False)
    chain_id: Mapped[str] = mapped_column(String(32), nullable=False)
    contract_address: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    metadata_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)

    signatures: Mapped[list["SignatureRecord"]] = relationship(
        back_populates="attestation", cascade="all, delete-orphan"
    )


class SignatureRecord(Base):
    """Post-quantum cryptographic signature attached to an attestation (M12a)."""

    __tablename__ = "signature_records"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    attestation_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("attestations.id", ondelete="CASCADE"), index=True, nullable=False
    )
    algorithm: Mapped[str] = mapped_column(String(64), nullable=False)
    library_version: Mapped[str] = mapped_column(String(64), nullable=False)
    public_key_id: Mapped[str] = mapped_column(String(64), nullable=False)
    public_key_b64: Mapped[str] = mapped_column(Text, nullable=False)
    signature_b64: Mapped[str] = mapped_column(Text, nullable=False)
    verification_status: Mapped[str] = mapped_column(String(24), nullable=False)
    test_vector_verified: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)

    attestation: Mapped["Attestation"] = relationship(back_populates="signatures")


class QuantumExperiment(Base):
    """Reproducible bounded Qiskit vs classical baseline experiment log (M12b)."""

    __tablename__ = "quantum_experiments"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    created_by_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    dataset_name: Mapped[str] = mapped_column(String(120), nullable=False)
    feature_count: Mapped[int] = mapped_column(Integer, nullable=False)
    sample_count: Mapped[int] = mapped_column(Integer, nullable=False)
    encoding_method: Mapped[str] = mapped_column(String(120), nullable=False)
    ansatz_or_kernel: Mapped[str] = mapped_column(String(120), nullable=False)
    shots: Mapped[int] = mapped_column(Integer, nullable=False)
    backend_name: Mapped[str] = mapped_column(String(120), nullable=False)
    circuit_depth: Mapped[int] = mapped_column(Integer, nullable=False)
    random_seed: Mapped[int] = mapped_column(Integer, nullable=False)
    quantum_metrics_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    classical_svm_metrics_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    classical_rf_metrics_json: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    limitations_note: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)


class Notification(Base):
    """User notifications for scans, critical findings, remediation, and connector alerts (M13)."""

    __tablename__ = "notifications"
    __table_args__ = (
        Index("ix_notifications_user_read", "user_id", "is_read"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=False
    )
    project_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("projects.id", ondelete="CASCADE"), nullable=True
    )
    category: Mapped[str] = mapped_column(String(48), nullable=False)
    title: Mapped[str] = mapped_column(String(160), nullable=False)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    is_read: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)




