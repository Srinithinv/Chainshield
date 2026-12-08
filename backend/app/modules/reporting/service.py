"""Reporting, notifications, and project posture endpoints (M13)."""

import csv
from datetime import datetime, timezone
import hashlib
import io
import json
from typing import Literal
from fastapi import APIRouter, Depends, Query, Response, status
from fpdf import FPDF
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.errors import AppError
from app.db import get_db
from app.models import (
    Attestation,
    Component,
    Finding,
    Notification,
    Project,
    ProjectMember,
    RemediationTask,
    Scan,
    ScanComponent,
    User,
    utc_now,
)
from app.modules.attestation.service import canonicalize_payload
from app.modules.audit.service import record_audit_event
from app.modules.auth.dependencies import get_current_user
from app.modules.projects.service import ALL_PROJECT_ROLES, require_project_access
from app.modules.vulnerabilities.service import get_connector_health


class NotificationOut(BaseModel):
    """Serialized user notification."""

    id: str
    project_id: str | None
    category: str
    title: str
    message: str
    is_read: bool
    created_at: datetime


class NotificationFeedOut(BaseModel):
    """Notifications feed with unread count."""

    unread_count: int
    items: list[NotificationOut]


def notify_project_members(
    db: Session,
    *,
    project_id: str,
    category: str,
    title: str,
    message: str,
) -> None:
    """Create notifications for all members of a project."""
    member_ids = db.scalars(
        select(ProjectMember.user_id).where(ProjectMember.project_id == project_id)
    ).all()
    for uid in member_ids:
        db.add(
            Notification(
                user_id=uid,
                project_id=project_id,
                category=category,
                title=title[:160],
                message=message[:1000],
            )
        )


def _csv_safe(value: object) -> str:
    """Neutralize spreadsheet formula injection in CSV exports."""
    text = "" if value is None else str(value)
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


def _build_project_report_payload(db: Session, *, project: Project) -> dict:
    latest_scan = db.scalar(
        select(Scan)
        .where(Scan.project_id == project.id)
        .order_by(Scan.created_at.desc())
        .limit(1)
    )
    findings = db.scalars(
        select(Finding)
        .where(Finding.project_id == project.id)
        .order_by(Finding.risk_score.desc())
    ).all()
    tasks = db.scalars(
        select(RemediationTask)
        .join(Finding, Finding.id == RemediationTask.finding_id)
        .where(Finding.project_id == project.id)
    ).all()
    latest_att = db.scalar(
        select(Attestation)
        .where(Attestation.project_id == project.id)
        .order_by(Attestation.created_at.desc())
        .limit(1)
    )

    components: list[dict] = []
    if latest_scan:
        comp_rows = db.execute(
            select(ScanComponent, Component)
            .join(Component, Component.id == ScanComponent.component_id)
            .where(ScanComponent.scan_id == latest_scan.id)
        ).all()
        components = [
            {
                "ecosystem": c.ecosystem,
                "package_name": c.package_name,
                "version": c.version,
                "purl": c.purl,
                "direct": sc.direct_flag,
                "depth": sc.depth,
                "resolution_status": sc.resolution_status,
            }
            for sc, c in comp_rows
        ]

    core_data = {
        "project": {
            "id": project.id,
            "name": project.name,
            "criticality": project.criticality,
            "ecosystems": project.ecosystem_config_json,
            "authorized_scope_note": project.authorized_scope_note,
        },
        "scan_scope": {
            "latest_scan_id": latest_scan.id if latest_scan else None,
            "latest_scan_status": latest_scan.status if latest_scan else None,
            "parser_version": latest_scan.parser_version if latest_scan else None,
            "input_hash": latest_scan.input_hash if latest_scan else None,
            "component_count": len(components),
        },
        "data_source_versions": {
            "advisory_sources": ["OSV (api.osv.dev)", "curated_local baseline"],
            "risk_engine": "chainshield-contextual-v1",
        },
        "dependencies": components,
        "findings": [
            {
                "id": f.id,
                "title": f.title,
                "type": f.finding_type,
                "severity": f.severity,
                "risk_score": f.risk_score,
                "priority": f.priority,
                "status": f.status,
                "fixed_in_scan_id": f.fixed_in_scan_id,
            }
            for f in findings
        ],
        "remediation_tasks": [
            {
                "id": t.id,
                "title": t.title,
                "status": t.status,
                "closed_scan_id": t.closed_scan_id,
            }
            for t in tasks
        ],
        "latest_attestation_digest": latest_att.digest if latest_att else None,
        "limitations": (
            "Portfolio prototype report. Absent advisories do not prove safety; "
            "ML anomaly scores are advisory only and require human review."
        ),
    }
    evidence_hash = hashlib.sha256(canonicalize_payload(core_data)).hexdigest()
    return {
        "generated_at": utc_now().isoformat(),
        "evidence_hash": evidence_hash,
        **core_data,
    }


def _render_pdf_bytes(report: dict) -> bytes:
    pdf = FPDF()
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()

    pdf.set_font("Helvetica", "B", 16)
    pdf.cell(0, 10, "ChainShield Security Assessment Report", ln=True)
    pdf.set_font("Helvetica", size=9)
    pdf.cell(0, 6, f"Project: {report['project']['name']} (Criticality: {report['project']['criticality']})", ln=True)
    pdf.cell(0, 6, f"Generated At: {report['generated_at']}", ln=True)
    pdf.cell(0, 6, f"Report Evidence SHA-256: {report['evidence_hash']}", ln=True)
    if report.get("latest_attestation_digest"):
        pdf.cell(0, 6, f"Latest Attestation Digest: {report['latest_attestation_digest']}", ln=True)
    pdf.ln(4)

    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(0, 8, "Scan Scope & Inventory", ln=True)
    pdf.set_font("Helvetica", size=9)
    scope = report["scan_scope"]
    pdf.cell(
        0,
        6,
        f"Latest Scan: {scope['latest_scan_id'] or 'None'} | Status: {scope['latest_scan_status'] or 'N/A'} | Components: {scope['component_count']}",
        ln=True,
    )
    pdf.ln(3)

    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(0, 8, f"Prioritized Findings ({len(report['findings'])})", ln=True)
    pdf.set_font("Helvetica", size=8)
    for f in report["findings"][:40]:
        line = f"[{f['priority']} | {f['risk_score']}] ({f['status']}) {f['title']}"
        safe_line = line.encode("latin-1", "replace").decode("latin-1")
        pdf.multi_cell(0, 5, safe_line)
    pdf.ln(3)

    pdf.set_font("Helvetica", "I", 8)
    pdf.multi_cell(0, 5, f"Limitations: {report['limitations']}")
    return bytes(pdf.output())


router = APIRouter(prefix="/api/v1", tags=["reporting_and_notifications"])


@router.get("/notifications", response_model=NotificationFeedOut)
def get_my_notifications(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> NotificationFeedOut:
    """List latest notifications and unread count for current user."""
    unread = (
        db.scalar(
            select(func.count(Notification.id)).where(
                Notification.user_id == current_user.id,
                Notification.is_read.is_(False),
            )
        )
        or 0
    )
    rows = db.scalars(
        select(Notification)
        .where(Notification.user_id == current_user.id)
        .order_by(Notification.created_at.desc())
        .limit(30)
    ).all()
    return NotificationFeedOut(
        unread_count=int(unread),
        items=[
            NotificationOut(
                id=n.id,
                project_id=n.project_id,
                category=n.category,
                title=n.title,
                message=n.message,
                is_read=n.is_read,
                created_at=n.created_at,
            )
            for n in rows
        ],
    )


@router.post("/notifications/read-all", status_code=status.HTTP_204_NO_CONTENT)
def mark_all_notifications_read(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> None:
    """Mark all notifications read for current user."""
    rows = db.scalars(
        select(Notification).where(
            Notification.user_id == current_user.id,
            Notification.is_read.is_(False),
        )
    ).all()
    for n in rows:
        n.is_read = True
    db.commit()


@router.post("/notifications/{notification_id}/read", status_code=status.HTTP_204_NO_CONTENT)
def mark_notification_read(
    notification_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> None:
    """Mark one notification read."""
    n = db.get(Notification, notification_id)
    if not n or n.user_id != current_user.id:
        raise AppError(
            status_code=status.HTTP_404_NOT_FOUND,
            code="notification_not_found",
            message="Notification not found.",
        )
    n.is_read = True
    db.commit()


@router.get("/projects/{project_id}/posture")
def get_project_posture(
    project_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    """Return high-level executive security posture metrics for a project."""
    project, _ = require_project_access(
        db,
        project_id=project_id,
        user=current_user,
        allowed_roles=ALL_PROJECT_ROLES,
        action_name="project.posture",
    )
    scans = db.scalars(
        select(Scan)
        .where(Scan.project_id == project.id)
        .order_by(Scan.created_at.desc())
    ).all()
    latest_scan = scans[0] if scans else None

    findings = db.scalars(
        select(Finding).where(Finding.project_id == project.id)
    ).all()
    tasks = db.scalars(
        select(RemediationTask)
        .join(Finding, Finding.id == RemediationTask.finding_id)
        .where(Finding.project_id == project.id)
    ).all()
    attestation_count = (
        db.scalar(select(func.count(Attestation.id)).where(Attestation.project_id == project.id))
        or 0
    )

    now = datetime.now(timezone.utc)
    overdue_tasks = sum(
        1
        for t in tasks
        if t.due_date
        and t.status != "verified_closed"
        and (t.due_date.replace(tzinfo=timezone.utc) if t.due_date.tzinfo is None else t.due_date)
        < now
    )

    open_statuses = {"open", "in_progress", "resolved_pending_verify"}
    open_findings = [f for f in findings if f.status in open_statuses]
    fixed_findings = [f for f in findings if f.status == "fixed"]
    max_risk = max((f.risk_score for f in open_findings), default=0.0)

    return {
        "project_id": project.id,
        "scan_count": len(scans),
        "latest_scan": {
            "id": latest_scan.id,
            "status": latest_scan.status,
            "filename": latest_scan.scope_json.get("filename"),
            "component_count": latest_scan.scope_json.get("component_count", 0),
            "vulnerability_count": latest_scan.scope_json.get("vulnerability_count", 0),
            "created_at": latest_scan.created_at.isoformat(),
        }
        if latest_scan
        else None,
        "total_findings": len(findings),
        "open_findings": len(open_findings),
        "fixed_findings": len(fixed_findings),
        "highest_open_risk": max_risk,
        "remediation_tasks": len(tasks),
        "overdue_tasks": overdue_tasks,
        "attestation_count": int(attestation_count),
        "connectors": [c.model_dump() for c in get_connector_health(db)],
    }


@router.get("/projects/{project_id}/reports/export")
def export_project_report(
    project_id: str,
    format: Literal["json", "csv", "pdf"] = Query(default="json"),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Response:
    """Export authorized project assessment report in JSON, CSV, or PDF format."""
    project, _ = require_project_access(
        db,
        project_id=project_id,
        user=current_user,
        allowed_roles=ALL_PROJECT_ROLES,
        action_name="report.export",
    )

    report = _build_project_report_payload(db, project=project)
    record_audit_event(
        db,
        actor_id=current_user.id,
        project_id=project.id,
        action="report.exported",
        target_type="project",
        target_id=project.id,
        outcome="success",
        metadata={"format": format, "evidence_hash": report["evidence_hash"]},
    )
    db.commit()

    safe_slug = "".join(ch if ch.isalnum() else "-" for ch in project.name.lower()).strip("-") or "project"

    if format == "json":
        body = json.dumps(report, indent=2)
        return Response(
            content=body,
            media_type="application/json",
            headers={
                "Content-Disposition": f'attachment; filename="chainshield-{safe_slug}-report.json"'
            },
        )

    if format == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["finding_id", "priority", "risk_score", "severity", "status", "type", "title", "fixed_in_scan_id", "evidence_hash"])
        for f in report["findings"]:
            writer.writerow(
                [
                    _csv_safe(f["id"]),
                    _csv_safe(f["priority"]),
                    _csv_safe(f["risk_score"]),
                    _csv_safe(f["severity"]),
                    _csv_safe(f["status"]),
                    _csv_safe(f["type"]),
                    _csv_safe(f["title"]),
                    _csv_safe(f["fixed_in_scan_id"] or ""),
                    _csv_safe(report["evidence_hash"]),
                ]
            )
        return Response(
            content=buf.getvalue(),
            media_type="text/csv",
            headers={
                "Content-Disposition": f'attachment; filename="chainshield-{safe_slug}-findings.csv"'
            },
        )

    pdf_bytes = _render_pdf_bytes(report)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="chainshield-{safe_slug}-report.pdf"'
        },
    )
