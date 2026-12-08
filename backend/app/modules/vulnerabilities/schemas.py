"""Pydantic schemas for vulnerability findings and connector health."""

from datetime import datetime
from pydantic import BaseModel


class ComponentVulnerabilityOut(BaseModel):
    """Matched vulnerability finding for a component inside a scan."""

    id: str
    scan_id: str
    component_id: str
    ecosystem: str
    package_name: str
    installed_version: str
    purl: str
    direct_flag: bool
    depth: int
    advisory_id: str
    aliases: list[str]
    source: str
    source_attribution: str
    severity: str
    cvss_score: float | None
    cvss_vector: str | None
    cwe_ids: list[str]
    summary: str
    fixed_version: str | None
    match_confidence: str
    references: list[str]
    retrieved_at: datetime
    evidence: dict


class VulnerabilityPage(BaseModel):
    """Paginated vulnerability matches for a scan with severity counts."""

    items: list[ComponentVulnerabilityOut]
    total: int
    limit: int
    offset: int
    summary: dict


class EnrichmentResultOut(BaseModel):
    """Summary returned when triggering vulnerability enrichment on a scan."""

    scan_id: str
    matched_count: int
    unresolved_skipped: int
    severity_counts: dict[str, int]
    warnings: list[str]


class ConnectorHealthOut(BaseModel):
    """Connector status and local cache statistics."""

    connector_name: str
    status: str
    last_success_at: datetime | None
    last_error_at: datetime | None
    last_error: str | None
    cached_packages: int
    stored_advisories: int
