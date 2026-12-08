"""Phase 4 risk scoring, findings triage, and remediation tables.

Revision ID: 0004_phase4_risk_and_remediation
Revises: 0003_phase3_vulnerability_intelligence
Create Date: 2026-12-05
"""

from alembic import op
import sqlalchemy as sa


revision = "0004_phase4_risk_and_remediation"
down_revision = "0003_phase3_vulnerability_intelligence"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "risk_policies",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("name", sa.String(length=64), nullable=False),
        sa.Column("weights_json", sa.JSON(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("name"),
    )

    op.create_table(
        "findings",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("project_id", sa.String(length=36), nullable=False),
        sa.Column("scan_id", sa.String(length=36), nullable=False),
        sa.Column("first_seen_scan_id", sa.String(length=36), nullable=True),
        sa.Column("component_id", sa.String(length=36), nullable=True),
        sa.Column("vulnerability_id", sa.String(length=36), nullable=True),
        sa.Column("finding_key", sa.String(length=320), nullable=False),
        sa.Column("finding_type", sa.String(length=32), nullable=False),
        sa.Column("title", sa.String(length=300), nullable=False),
        sa.Column("severity", sa.String(length=24), nullable=False),
        sa.Column("risk_score", sa.Float(), nullable=False),
        sa.Column("priority", sa.String(length=8), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("assignee_id", sa.String(length=36), nullable=True),
        sa.Column("triage_rationale", sa.Text(), nullable=False),
        sa.Column("accepted_risk_expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("fixed_in_scan_id", sa.String(length=36), nullable=True),
        sa.Column("explanation_json", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["assignee_id"], ["users.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["component_id"], ["components.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["first_seen_scan_id"], ["scans.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["fixed_in_scan_id"], ["scans.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["scan_id"], ["scans.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["vulnerability_id"], ["vulnerabilities.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("project_id", "finding_key", name="uq_project_finding_key"),
    )
    op.create_index("ix_findings_assignee_id", "findings", ["assignee_id"], unique=False)
    op.create_index("ix_findings_component_id", "findings", ["component_id"], unique=False)
    op.create_index("ix_findings_finding_key", "findings", ["finding_key"], unique=False)
    op.create_index("ix_findings_priority", "findings", ["priority"], unique=False)
    op.create_index("ix_findings_project_id", "findings", ["project_id"], unique=False)
    op.create_index(
        "ix_findings_project_status_risk",
        "findings",
        ["project_id", "status", "risk_score"],
        unique=False,
    )
    op.create_index("ix_findings_risk_score", "findings", ["risk_score"], unique=False)
    op.create_index("ix_findings_scan_id", "findings", ["scan_id"], unique=False)
    op.create_index("ix_findings_severity", "findings", ["severity"], unique=False)
    op.create_index("ix_findings_status", "findings", ["status"], unique=False)
    op.create_index("ix_findings_vulnerability_id", "findings", ["vulnerability_id"], unique=False)

    op.create_table(
        "finding_comments",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("finding_id", sa.String(length=36), nullable=False),
        sa.Column("author_id", sa.String(length=36), nullable=True),
        sa.Column("body", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["author_id"], ["users.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["finding_id"], ["findings.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_finding_comments_finding_id", "finding_comments", ["finding_id"], unique=False)

    op.create_table(
        "remediation_tasks",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("finding_id", sa.String(length=36), nullable=False),
        sa.Column("assignee_id", sa.String(length=36), nullable=True),
        sa.Column("title", sa.String(length=255), nullable=False),
        sa.Column("guidance", sa.Text(), nullable=False),
        sa.Column("due_date", sa.DateTime(timezone=True), nullable=True),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("resolution", sa.Text(), nullable=False),
        sa.Column("closed_scan_id", sa.String(length=36), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["assignee_id"], ["users.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["closed_scan_id"], ["scans.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["finding_id"], ["findings.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_remediation_tasks_assignee_id", "remediation_tasks", ["assignee_id"], unique=False)
    op.create_index("ix_remediation_tasks_finding_id", "remediation_tasks", ["finding_id"], unique=False)
    op.create_index("ix_remediation_tasks_status", "remediation_tasks", ["status"], unique=False)


def downgrade() -> None:
    op.drop_index("ix_remediation_tasks_status", table_name="remediation_tasks")
    op.drop_index("ix_remediation_tasks_finding_id", table_name="remediation_tasks")
    op.drop_index("ix_remediation_tasks_assignee_id", table_name="remediation_tasks")
    op.drop_table("remediation_tasks")
    op.drop_index("ix_finding_comments_finding_id", table_name="finding_comments")
    op.drop_table("finding_comments")
    op.drop_index("ix_findings_vulnerability_id", table_name="findings")
    op.drop_index("ix_findings_status", table_name="findings")
    op.drop_index("ix_findings_severity", table_name="findings")
    op.drop_index("ix_findings_scan_id", table_name="findings")
    op.drop_index("ix_findings_risk_score", table_name="findings")
    op.drop_index("ix_findings_project_status_risk", table_name="findings")
    op.drop_index("ix_findings_project_id", table_name="findings")
    op.drop_index("ix_findings_priority", table_name="findings")
    op.drop_index("ix_findings_finding_key", table_name="findings")
    op.drop_index("ix_findings_component_id", table_name="findings")
    op.drop_index("ix_findings_assignee_id", table_name="findings")
    op.drop_table("findings")
    op.drop_table("risk_policies")
