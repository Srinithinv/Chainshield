"""Phases 5-8 tables: ML assessments, validation jobs, attestations, PQC signatures, quantum lab, notifications.

Revision ID: 0005_phases5_to_8_modules
Revises: 0004_phase4_risk_and_remediation
Create Date: 2026-12-05
"""

from alembic import op
import sqlalchemy as sa


revision = "0005_phases5_to_8_modules"
down_revision = "0004_phase4_risk_and_remediation"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "model_assessments",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("project_id", sa.String(length=36), nullable=False),
        sa.Column("scan_id", sa.String(length=36), nullable=False),
        sa.Column("component_id", sa.String(length=36), nullable=True),
        sa.Column("finding_id", sa.String(length=36), nullable=True),
        sa.Column("package_name", sa.String(length=255), nullable=False),
        sa.Column("ecosystem", sa.String(length=32), nullable=False),
        sa.Column("version", sa.String(length=128), nullable=False),
        sa.Column("model_version", sa.String(length=64), nullable=False),
        sa.Column("feature_snapshot_json", sa.JSON(), nullable=False),
        sa.Column("available_features_json", sa.JSON(), nullable=False),
        sa.Column("score", sa.Float(), nullable=False),
        sa.Column("rule_score", sa.Float(), nullable=False),
        sa.Column("confidence", sa.Float(), nullable=False),
        sa.Column("review_status", sa.String(length=32), nullable=False),
        sa.Column("reviewer_id", sa.String(length=36), nullable=True),
        sa.Column("review_note", sa.Text(), nullable=False),
        sa.Column("explanation_json", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["component_id"], ["components.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["finding_id"], ["findings.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["reviewer_id"], ["users.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["scan_id"], ["scans.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_model_assess_scan_score", "model_assessments", ["scan_id", "score"], unique=False)
    op.create_index("ix_model_assessments_project_id", "model_assessments", ["project_id"], unique=False)
    op.create_index("ix_model_assessments_scan_id", "model_assessments", ["scan_id"], unique=False)

    op.create_table(
        "validation_jobs",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("project_id", sa.String(length=36), nullable=False),
        sa.Column("requested_by_id", sa.String(length=36), nullable=True),
        sa.Column("approved_by_id", sa.String(length=36), nullable=True),
        sa.Column("target_name", sa.String(length=120), nullable=False),
        sa.Column("approved_scope", sa.String(length=255), nullable=False),
        sa.Column("authorization_record", sa.JSON(), nullable=False),
        sa.Column("tool_profile", sa.String(length=64), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("command_profile", sa.String(length=255), nullable=False),
        sa.Column("tool_version", sa.String(length=64), nullable=False),
        sa.Column("logs", sa.Text(), nullable=False),
        sa.Column("result_summary_json", sa.JSON(), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["approved_by_id"], ["users.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["requested_by_id"], ["users.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_validation_jobs_project_id", "validation_jobs", ["project_id"], unique=False)
    op.create_index("ix_validation_jobs_status", "validation_jobs", ["status"], unique=False)

    op.create_table(
        "attestations",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("project_id", sa.String(length=36), nullable=False),
        sa.Column("scan_id", sa.String(length=36), nullable=False),
        sa.Column("created_by_id", sa.String(length=36), nullable=True),
        sa.Column("report_object_key", sa.String(length=500), nullable=False),
        sa.Column("digest_algorithm", sa.String(length=24), nullable=False),
        sa.Column("digest", sa.String(length=64), nullable=False),
        sa.Column("schema_version", sa.String(length=24), nullable=False),
        sa.Column("ledger_mode", sa.String(length=48), nullable=False),
        sa.Column("ledger_tx_id", sa.String(length=128), nullable=False),
        sa.Column("chain_id", sa.String(length=32), nullable=False),
        sa.Column("contract_address", sa.String(length=64), nullable=False),
        sa.Column("metadata_json", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["created_by_id"], ["users.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["scan_id"], ["scans.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_attestations_digest", "attestations", ["digest"], unique=False)
    op.create_index("ix_attestations_project_id", "attestations", ["project_id"], unique=False)
    op.create_index("ix_attestations_scan_id", "attestations", ["scan_id"], unique=False)

    op.create_table(
        "signature_records",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("attestation_id", sa.String(length=36), nullable=False),
        sa.Column("algorithm", sa.String(length=64), nullable=False),
        sa.Column("library_version", sa.String(length=64), nullable=False),
        sa.Column("public_key_id", sa.String(length=64), nullable=False),
        sa.Column("public_key_b64", sa.Text(), nullable=False),
        sa.Column("signature_b64", sa.Text(), nullable=False),
        sa.Column("verification_status", sa.String(length=24), nullable=False),
        sa.Column("test_vector_verified", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["attestation_id"], ["attestations.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_signature_records_attestation_id", "signature_records", ["attestation_id"], unique=False)

    op.create_table(
        "quantum_experiments",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("created_by_id", sa.String(length=36), nullable=True),
        sa.Column("dataset_name", sa.String(length=120), nullable=False),
        sa.Column("feature_count", sa.Integer(), nullable=False),
        sa.Column("sample_count", sa.Integer(), nullable=False),
        sa.Column("encoding_method", sa.String(length=120), nullable=False),
        sa.Column("ansatz_or_kernel", sa.String(length=120), nullable=False),
        sa.Column("shots", sa.Integer(), nullable=False),
        sa.Column("backend_name", sa.String(length=120), nullable=False),
        sa.Column("circuit_depth", sa.Integer(), nullable=False),
        sa.Column("random_seed", sa.Integer(), nullable=False),
        sa.Column("quantum_metrics_json", sa.JSON(), nullable=False),
        sa.Column("classical_svm_metrics_json", sa.JSON(), nullable=False),
        sa.Column("classical_rf_metrics_json", sa.JSON(), nullable=False),
        sa.Column("limitations_note", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["created_by_id"], ["users.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )

    op.create_table(
        "notifications",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("user_id", sa.String(length=36), nullable=False),
        sa.Column("project_id", sa.String(length=36), nullable=True),
        sa.Column("category", sa.String(length=48), nullable=False),
        sa.Column("title", sa.String(length=160), nullable=False),
        sa.Column("message", sa.Text(), nullable=False),
        sa.Column("is_read", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_notifications_user_id", "notifications", ["user_id"], unique=False)
    op.create_index("ix_notifications_user_read", "notifications", ["user_id", "is_read"], unique=False)


def downgrade() -> None:
    op.drop_index("ix_notifications_user_read", table_name="notifications")
    op.drop_index("ix_notifications_user_id", table_name="notifications")
    op.drop_table("notifications")
    op.drop_table("quantum_experiments")
    op.drop_index("ix_signature_records_attestation_id", table_name="signature_records")
    op.drop_table("signature_records")
    op.drop_index("ix_attestations_scan_id", table_name="attestations")
    op.drop_index("ix_attestations_project_id", table_name="attestations")
    op.drop_index("ix_attestations_digest", table_name="attestations")
    op.drop_table("attestations")
    op.drop_index("ix_validation_jobs_status", table_name="validation_jobs")
    op.drop_index("ix_validation_jobs_project_id", table_name="validation_jobs")
    op.drop_table("validation_jobs")
    op.drop_index("ix_model_assessments_scan_id", table_name="model_assessments")
    op.drop_index("ix_model_assessments_project_id", table_name="model_assessments")
    op.drop_index("ix_model_assess_scan_score", table_name="model_assessments")
    op.drop_table("model_assessments")
