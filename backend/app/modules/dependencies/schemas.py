"""Pydantic schemas for scans, component inventory, and dependency graph endpoints."""

from datetime import datetime
from pydantic import BaseModel


class ScanArtifactOut(BaseModel):
    """Metadata for an uploaded artifact linked to a scan."""

    id: str
    original_filename: str
    artifact_type: str
    checksum: str
    size: int
    retention_until: datetime


class ScanOut(BaseModel):
    """Scan status, summary counts, and parse warnings."""

    id: str
    project_id: str
    input_type: str
    input_hash: str
    status: str
    parser_version: str
    started_at: datetime | None
    completed_at: datetime | None
    created_at: datetime
    error_message: str | None
    scope: dict
    artifacts: list[ScanArtifactOut] = []


class ScanPage(BaseModel):
    """Paginated scan history for a project."""

    items: list[ScanOut]
    total: int
    limit: int
    offset: int


class ComponentOut(BaseModel):
    """Normalized component entry for a scan."""

    component_id: str
    ecosystem: str
    package_name: str
    version: str
    purl: str
    direct_flag: bool
    depth: int
    source_file: str
    resolution_status: str
    license_id: str | None
    raw_spec: str
    metadata: dict


class ComponentPage(BaseModel):
    """Paginated normalized dependency inventory with summary counts."""

    items: list[ComponentOut]
    total: int
    limit: int
    offset: int
    summary: dict


class GraphNodeOut(BaseModel):
    """Node in the dependency explorer graph."""

    id: str
    ecosystem: str
    package_name: str
    version: str
    purl: str
    direct_flag: bool
    depth: int
    resolution_status: str


class GraphEdgeOut(BaseModel):
    """Directed edge in the dependency explorer graph."""

    parent_component_id: str | None
    child_component_id: str
    depth: int
    direct_flag: bool
    source_file: str


class DependencyGraphOut(BaseModel):
    """Dependency graph payload for a scan."""

    scan_id: str
    nodes: list[GraphNodeOut]
    edges: list[GraphEdgeOut]
