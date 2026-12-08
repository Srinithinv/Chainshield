"""Pydantic schemas for audit log queries."""

from datetime import datetime
from pydantic import BaseModel


class AuditEventOut(BaseModel):
    """Serialized append-only audit event."""

    id: str
    actor_id: str | None
    actor_email: str | None = None
    project_id: str | None
    action: str
    target_type: str
    target_id: str
    timestamp: datetime
    outcome: str
    metadata: dict


class AuditEventPage(BaseModel):
    """Paginated audit log response."""

    items: list[AuditEventOut]
    total: int
    limit: int
    offset: int
