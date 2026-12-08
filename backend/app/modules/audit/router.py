"""Platform-wide audit log endpoint (platform_admin only)."""

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.db import get_db
from app.models import User
from app.modules.audit.schemas import AuditEventPage
from app.modules.audit.service import list_audit_events
from app.modules.auth.dependencies import require_platform_admin


router = APIRouter(prefix="/api/v1/admin", tags=["audit"])


@router.get("/audit-events", response_model=AuditEventPage)
def get_platform_audit_events(
    action: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    _admin: User = Depends(require_platform_admin),
    db: Session = Depends(get_db),
) -> AuditEventPage:
    """Query platform-wide append-only audit events (platform_admin only)."""
    return list_audit_events(db, action=action, limit=limit, offset=offset)
