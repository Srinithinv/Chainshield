"""Phase 2 dependency analysis tables (scans, artifacts, components, edges).

Revision ID: 0002_phase2_dependency_analysis
Revises: 0001_phase1_core_platform
Create Date: 2026-12-05
"""

from alembic import op
import sqlalchemy as sa


revision = "0002_phase2_dependency_analysis"
down_revision = "0001_phase1_core_platform"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "scans",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("project_id", sa.String(length=36), nullable=False),
        sa.Column("created_by_id", sa.String(length=36), nullable=True),
        sa.Column("input_type", sa.String(length=24), nullable=False),
        sa.Column("input_hash", sa.String(length=64), nullable=False),
        sa.Column("idempotency_key", sa.String(length=120), nullable=True),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("parser_version", sa.String(length=64), nullable=False),
        sa.Column("scope_json", sa.JSON(), nullable=False),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["created_by_id"], ["users.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("project_id", "idempotency_key", name="uq_scan_idempotency"),
    )
    op.create_index("ix_scans_created_at", "scans", ["created_at"], unique=False)
    op.create_index("ix_scans_project_id", "scans", ["project_id"], unique=False)
    op.create_index("ix_scans_project_status", "scans", ["project_id", "status"], unique=False)
    op.create_index("ix_scans_status", "scans", ["status"], unique=False)

    op.create_table(
        "scan_artifacts",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("scan_id", sa.String(length=36), nullable=False),
        sa.Column("object_key", sa.String(length=500), nullable=False),
        sa.Column("original_filename", sa.String(length=255), nullable=False),
        sa.Column("artifact_type", sa.String(length=32), nullable=False),
        sa.Column("checksum", sa.String(length=64), nullable=False),
        sa.Column("size", sa.Integer(), nullable=False),
        sa.Column("retention_until", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["scan_id"], ["scans.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_scan_artifacts_scan_id", "scan_artifacts", ["scan_id"], unique=False)

    op.create_table(
        "components",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("ecosystem", sa.String(length=32), nullable=False),
        sa.Column("package_name", sa.String(length=255), nullable=False),
        sa.Column("version", sa.String(length=128), nullable=False),
        sa.Column("purl", sa.String(length=500), nullable=False),
        sa.Column("metadata_json", sa.JSON(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("ecosystem", "package_name", "version", name="uq_component_identity"),
    )
    op.create_index("ix_components_eco_name", "components", ["ecosystem", "package_name"], unique=False)
    op.create_index("ix_components_ecosystem", "components", ["ecosystem"], unique=False)
    op.create_index("ix_components_package_name", "components", ["package_name"], unique=False)
    op.create_index("ix_components_purl", "components", ["purl"], unique=False)

    op.create_table(
        "scan_components",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("scan_id", sa.String(length=36), nullable=False),
        sa.Column("component_id", sa.String(length=36), nullable=False),
        sa.Column("direct_flag", sa.Boolean(), nullable=False),
        sa.Column("depth", sa.Integer(), nullable=False),
        sa.Column("source_file", sa.String(length=255), nullable=False),
        sa.Column("resolution_status", sa.String(length=24), nullable=False),
        sa.Column("license_id", sa.String(length=120), nullable=True),
        sa.Column("raw_spec", sa.String(length=255), nullable=False),
        sa.ForeignKeyConstraint(["component_id"], ["components.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["scan_id"], ["scans.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("scan_id", "component_id", "source_file", name="uq_scan_component_source"),
    )
    op.create_index("ix_scan_components_component_id", "scan_components", ["component_id"], unique=False)
    op.create_index("ix_scan_components_scan_id", "scan_components", ["scan_id"], unique=False)

    op.create_table(
        "dependency_edges",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("scan_id", sa.String(length=36), nullable=False),
        sa.Column("parent_component_id", sa.String(length=36), nullable=True),
        sa.Column("child_component_id", sa.String(length=36), nullable=False),
        sa.Column("depth", sa.Integer(), nullable=False),
        sa.Column("direct_flag", sa.Boolean(), nullable=False),
        sa.Column("source_file", sa.String(length=255), nullable=False),
        sa.ForeignKeyConstraint(["child_component_id"], ["components.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["parent_component_id"], ["components.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["scan_id"], ["scans.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_dependency_edges_scan_id", "dependency_edges", ["scan_id"], unique=False)
    op.create_index("ix_edges_scan_parent", "dependency_edges", ["scan_id", "parent_component_id"], unique=False)


def downgrade() -> None:
    op.drop_index("ix_edges_scan_parent", table_name="dependency_edges")
    op.drop_index("ix_dependency_edges_scan_id", table_name="dependency_edges")
    op.drop_table("dependency_edges")
    op.drop_index("ix_scan_components_scan_id", table_name="scan_components")
    op.drop_index("ix_scan_components_component_id", table_name="scan_components")
    op.drop_table("scan_components")
    op.drop_index("ix_components_purl", table_name="components")
    op.drop_index("ix_components_package_name", table_name="components")
    op.drop_index("ix_components_ecosystem", table_name="components")
    op.drop_index("ix_components_eco_name", table_name="components")
    op.drop_table("components")
    op.drop_index("ix_scan_artifacts_scan_id", table_name="scan_artifacts")
    op.drop_table("scan_artifacts")
    op.drop_index("ix_scans_status", table_name="scans")
    op.drop_index("ix_scans_project_status", table_name="scans")
    op.drop_index("ix_scans_project_id", table_name="scans")
    op.drop_index("ix_scans_created_at", table_name="scans")
    op.drop_table("scans")
