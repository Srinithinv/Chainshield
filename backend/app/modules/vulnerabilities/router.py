"""REST endpoints for vulnerability intelligence enrichment and connector health."""

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.db import get_db
from app.models import User
from app.modules.auth.dependencies import get_current_user
from app.modules.vulnerabilities.schemas import (
    ConnectorHealthOut,
    EnrichmentResultOut,
    VulnerabilityPage,
)
from app.modules.vulnerabilities.service import (
    get_connector_health,
    list_scan_vulnerabilities,
    trigger_scan_enrichment,
)


router = APIRouter(prefix="/api/v1", tags=["vulnerabilities"])


@router.post("/scans/{scan_id}/enrich", response_model=EnrichmentResultOut)
def enrich_scan(
    scan_id: str,
    force_refresh: bool = Query(default=True),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> EnrichmentResultOut:
    """Refresh vulnerability intelligence matching for a scan."""
    return trigger_scan_enrichment(
        db, scan_id=scan_id, user=current_user, force_refresh=force_refresh
    )


@router.get("/scans/{scan_id}/vulnerabilities", response_model=VulnerabilityPage)
def get_scan_vulnerabilities(
    scan_id: str,
    severity: str | None = Query(default=None),
    ecosystem: str | None = Query(default=None),
    search: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> VulnerabilityPage:
    """List matched vulnerabilities and source evidence for a scan."""
    return list_scan_vulnerabilities(
        db,
        scan_id=scan_id,
        user=current_user,
        severity=severity,
        ecosystem=ecosystem,
        search=search,
        limit=limit,
        offset=offset,
    )


@router.get("/connectors/health", response_model=list[ConnectorHealthOut])
def read_connector_health(
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[ConnectorHealthOut]:
    """Return vulnerability connector health and cache statistics."""
    return get_connector_health(db)
