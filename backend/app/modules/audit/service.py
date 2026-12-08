"""Append-only audit logging service (no update or delete operations)."""

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models import AuditEvent, User
from app.modules.audit.schemas import AuditEventOut, AuditEventPage


def record_audit_event(
    db: Session,
    *,
    actor_id: str | None,
    project_id: str | None,
    action: str,
    target_type: str,
    target_id: str,
    outcome: str,
    metadata: dict | None = None,
) -> AuditEvent:
    """Append a security or governance event to the audit log."""
    event = AuditEvent(
        actor_id=actor_id,
        project_id=project_id,
        action=action,
        target_type=target_type,
        target_id=target_id,
        outcome=outcome,
        metadata_json=metadata or {},
    )
    db.add(event)
    return event


def list_audit_events(
    db: Session,
    *,
    project_id: str | None = None,
    action: str | None = None,
    limit: int = 50,
    offset: int = 0,
) -> AuditEventPage:
    """Return paginated audit events ordered newest first."""
    base_stmt = select(AuditEvent)
    count_stmt = select(func.count(AuditEvent.id))

    if project_id is not None:
        base_stmt = base_stmt.where(AuditEvent.project_id == project_id)
        count_stmt = count_stmt.where(AuditEvent.project_id == project_id)
    if action is not None:
        base_stmt = base_stmt.where(AuditEvent.action == action)
        count_stmt = count_stmt.where(AuditEvent.action == action)

    total = db.scalar(count_stmt) or 0
    rows = db.scalars(
        base_stmt.order_by(AuditEvent.timestamp.desc()).limit(limit).offset(offset)
    ).all()

    actor_ids = {row.actor_id for row in rows if row.actor_id}
    actor_emails: dict[str, str] = {}
    if actor_ids:
        users = db.scalars(select(User).where(User.id.in_(actor_ids))).all()
        actor_emails = {u.id: u.email for u in users}

    items = [
        AuditEventOut(
            id=row.id,
            actor_id=row.actor_id,
            actor_email=actor_emails.get(row.actor_id) if row.actor_id else None,
            project_id=row.project_id,
            action=row.action,
            target_type=row.target_type,
            target_id=row.target_id,
            timestamp=row.timestamp,
            outcome=row.outcome,
            metadata=row.metadata_json,
        )
        for row in rows
    ]
    return AuditEventPage(items=items, total=total, limit=limit, offset=offset)
