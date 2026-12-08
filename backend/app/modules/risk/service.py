"""Service layer for findings prioritization, triage, remediation, and re-scan verification."""

from datetime import timezone
from fastapi import status
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.core.errors import AppError
from app.models import (
    Component,
    ComponentVulnerability,
    Finding,
    FindingComment,
    Project,
    ProjectMember,
    RemediationTask,
    RiskPolicy,
    Scan,
    ScanComponent,
    User,
    Vulnerability,
    utc_now,
)
from app.modules.audit.service import record_audit_event
from app.modules.projects.service import ALL_PROJECT_ROLES, require_project_access
from app.modules.risk.schemas import (
    FindingCommentOut,
    FindingDetailOut,
    FindingOut,
    FindingPage,
    FindingUpdateRequest,
    RemediationTaskCreateRequest,
    RemediationTaskOut,
    RemediationTaskUpdateRequest,
    RiskPolicyOut,
    RiskPolicyUpdateRequest,
    ScanDiffOut,
)
from app.modules.risk.scoring import DEFAULT_RISK_WEIGHTS, compute_contextual_risk
from app.modules.vulnerabilities.kev_connector import match_kev_entry, sync_kev_catalog


def _ensure_utc(dt):
    if dt is None:
        return None
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt


def _canonical_advisory_id(vuln: Vulnerability) -> str:
    all_ids = {vuln.advisory_id.upper(), *(a.upper() for a in (vuln.aliases_json or []))}
    cves = sorted(i for i in all_ids if i.startswith("CVE-"))
    if cves:
        return cves[0]
    ghsas = sorted(i for i in all_ids if i.startswith("GHSA-"))
    if ghsas:
        return ghsas[0]
    return vuln.advisory_id.upper()


def get_or_create_default_risk_policy(db: Session) -> RiskPolicy:
    """Return the default risk scoring policy, creating it if absent."""
    policy = db.scalar(select(RiskPolicy).where(RiskPolicy.name == "default"))
    if not policy:
        policy = RiskPolicy(
            name="default",
            weights_json=dict(DEFAULT_RISK_WEIGHTS),
            updated_at=utc_now(),
        )
        db.add(policy)
        db.flush()
    return policy


def _user_email_map(db: Session, user_ids: set[str | None]) -> dict[str, str]:
    clean_ids = {uid for uid in user_ids if uid}
    if not clean_ids:
        return {}
    rows = db.scalars(select(User).where(User.id.in_(clean_ids))).all()
    return {u.id: u.email for u in rows}


def _to_finding_out(
    f: Finding,
    emails: dict[str, str],
    comp: Component | None = None,
    vuln: Vulnerability | None = None,
) -> FindingOut:
    c = comp or f.component
    v = vuln or f.vulnerability
    return FindingOut(
        id=f.id,
        project_id=f.project_id,
        scan_id=f.scan_id,
        first_seen_scan_id=f.first_seen_scan_id,
        component_id=f.component_id,
        vulnerability_id=f.vulnerability_id,
        package_name=c.package_name if c else None,
        package_version=c.version if c else None,
        ecosystem=c.ecosystem if c else None,
        advisory_id=v.advisory_id if v else None,
        finding_key=f.finding_key,
        finding_type=f.finding_type,
        title=f.title,
        severity=f.severity,
        risk_score=f.risk_score,
        priority=f.priority,
        status=f.status,
        assignee_id=f.assignee_id,
        assignee_email=emails.get(f.assignee_id) if f.assignee_id else None,
        triage_rationale=f.triage_rationale,
        accepted_risk_expires_at=f.accepted_risk_expires_at,
        fixed_in_scan_id=f.fixed_in_scan_id,
        explanation=f.explanation_json,
        created_at=f.created_at,
        updated_at=f.updated_at,
    )


def _to_task_out(
    task: RemediationTask,
    emails: dict[str, str],
    finding: Finding | None = None,
) -> RemediationTaskOut:
    f = finding or task.finding
    return RemediationTaskOut(
        id=task.id,
        finding_id=task.finding_id,
        finding_title=f.title if f else None,
        finding_priority=f.priority if f else None,
        finding_status=f.status if f else None,
        assignee_id=task.assignee_id,
        assignee_email=emails.get(task.assignee_id) if task.assignee_id else None,
        title=task.title,
        guidance=task.guidance,
        due_date=task.due_date,
        status=task.status,
        resolution=task.resolution,
        closed_scan_id=task.closed_scan_id,
        created_at=task.created_at,
        updated_at=task.updated_at,
    )


def sync_findings_for_scan(
    db: Session,
    *,
    scan: Scan,
    actor_id: str | None = None,
) -> dict:
    """
    Create/update contextual risk findings from scan vulnerabilities and verify
    whether previously open findings were fixed or removed in this new scan.
    """
    project = db.get(Project, scan.project_id)
    if not project:
        return {"created": 0, "updated": 0, "verified_fixed": 0, "reopened": 0}

    policy = get_or_create_default_risk_policy(db)
    now = utc_now()

    # Load all components present in this scan to detect upgrades vs removals during re-scan
    sc_rows = db.execute(
        select(ScanComponent, Component)
        .join(Component, Component.id == ScanComponent.component_id)
        .where(ScanComponent.scan_id == scan.id)
    ).all()

    covered_ecosystems: set[str] = set()
    scan_pkg_versions: dict[tuple[str, str], list[str]] = {}
    sc_context_by_comp: dict[str, tuple[bool, int, bool]] = {}
    for sc, comp in sc_rows:
        covered_ecosystems.add(comp.ecosystem)
        scan_pkg_versions.setdefault((comp.ecosystem, comp.package_name), []).append(
            comp.version
        )
        is_dev = bool((comp.metadata_json or {}).get("dev") or (comp.metadata_json or {}).get("scope") == "dev")
        prev = sc_context_by_comp.get(comp.id)
        if not prev:
            sc_context_by_comp[comp.id] = (sc.direct_flag, sc.depth, is_dev)
        else:
            sc_context_by_comp[comp.id] = (
                prev[0] or sc.direct_flag,
                min(prev[1], sc.depth),
                prev[2] and is_dev,
            )

    # Load matched vulnerabilities for this scan
    cv_rows = db.execute(
        select(ComponentVulnerability, Component, Vulnerability)
        .join(Component, Component.id == ComponentVulnerability.component_id)
        .join(Vulnerability, Vulnerability.id == ComponentVulnerability.vulnerability_id)
        .where(ComponentVulnerability.scan_id == scan.id)
    ).all()

    seen_keys: set[str] = set()
    created_count = 0
    updated_count = 0
    reopened_count = 0
    verified_fixed_count = 0

    kev_catalog = sync_kev_catalog(db, force_refresh=False)

    for cv, comp, vuln in cv_rows:
        canon_adv = _canonical_advisory_id(vuln)
        finding_key = f"vuln:{comp.ecosystem}:{comp.package_name}:{canon_adv}"
        seen_keys.add(finding_key)

        kev_hit = match_kev_entry(
            kev_catalog,
            advisory_id=vuln.advisory_id,
            aliases=vuln.aliases_json or [],
        )
        direct_flag, depth, is_dev = sc_context_by_comp.get(comp.id, (True, 1, False))
        risk_res = compute_contextual_risk(
            severity=vuln.severity,
            cvss_score=vuln.cvss_score,
            cwe_ids=vuln.cwe_ids_json or [],
            summary=vuln.summary,
            direct_flag=direct_flag,
            depth=depth,
            is_dev=is_dev,
            project_criticality=project.criticality,
            match_confidence=cv.match_confidence,
            fixed_version=cv.fixed_version,
            weights=policy.weights_json,
            is_kev=bool(kev_hit),
            kev_details=kev_hit,
        )

        title = f"{comp.package_name}@{comp.version}: {canon_adv} ({vuln.severity})"
        existing = db.scalar(
            select(Finding).where(
                Finding.project_id == project.id,
                Finding.finding_key == finding_key,
            )
        )
        if existing:
            existing.scan_id = scan.id
            existing.component_id = comp.id
            existing.vulnerability_id = vuln.id
            existing.title = title[:300]
            existing.severity = vuln.severity
            existing.risk_score = risk_res.risk_score
            existing.priority = risk_res.priority
            existing.fixed_in_scan_id = None
            existing.explanation_json = risk_res.explanation
            existing.updated_at = now

            if existing.status == "fixed":
                existing.status = "open"
                reopened_count += 1
                record_audit_event(
                    db,
                    actor_id=actor_id,
                    project_id=project.id,
                    action="finding.reopened",
                    target_type="finding",
                    target_id=existing.id,
                    outcome="success",
                    metadata={"scan_id": scan.id, "reason": "detected_again_on_rescan"},
                )
            elif (
                existing.status == "accepted_risk"
                and existing.accepted_risk_expires_at is not None
                and _ensure_utc(existing.accepted_risk_expires_at) <= now
            ):
                existing.status = "open"
                reopened_count += 1
                record_audit_event(
                    db,
                    actor_id=actor_id,
                    project_id=project.id,
                    action="finding.risk_acceptance_expired",
                    target_type="finding",
                    target_id=existing.id,
                    outcome="success",
                    metadata={"scan_id": scan.id},
                )
            updated_count += 1
        else:
            db.add(
                Finding(
                    project_id=project.id,
                    scan_id=scan.id,
                    first_seen_scan_id=scan.id,
                    component_id=comp.id,
                    vulnerability_id=vuln.id,
                    finding_key=finding_key,
                    finding_type="vulnerability",
                    title=title[:300],
                    severity=vuln.severity,
                    risk_score=risk_res.risk_score,
                    priority=risk_res.priority,
                    status="open",
                    explanation_json=risk_res.explanation,
                    created_at=now,
                    updated_at=now,
                )
            )
            created_count += 1

    # Re-scan verification: check previously open/in_progress/pending findings in covered ecosystems
    open_statuses = {"open", "in_progress", "resolved_pending_verify"}
    candidate_findings = db.scalars(
        select(Finding).where(
            Finding.project_id == project.id,
            Finding.finding_type == "vulnerability",
            Finding.status.in_(open_statuses),
        )
    ).all()

    for f in candidate_findings:
        if f.finding_key in seen_keys:
            continue
        parts = f.finding_key.split(":", 3)
        if len(parts) < 4:
            continue
        f_eco, f_pkg = parts[1], parts[2]
        if f_eco not in covered_ecosystems:
            continue

        new_versions = scan_pkg_versions.get((f_eco, f_pkg), [])
        if "unresolved" in new_versions:
            # Do not mark fixed if the package became unpinned/unresolved
            continue

        if new_versions:
            reason = (
                f"Verified in scan {scan.id[:8]}: '{f_pkg}' updated to non-vulnerable "
                f"version ({', '.join(sorted(set(new_versions)))})."
            )
        else:
            reason = (
                f"Verified in scan {scan.id[:8]}: '{f_pkg}' no longer present in "
                "scanned dependency inventory."
            )

        f.status = "fixed"
        f.fixed_in_scan_id = scan.id
        f.updated_at = now
        f.explanation_json = {
            **f.explanation_json,
            "closure_verification": {
                "verified_in_scan_id": scan.id,
                "verified_at": now.isoformat(),
                "reason": reason,
            },
        }

        open_tasks = db.scalars(
            select(RemediationTask).where(
                RemediationTask.finding_id == f.id,
                RemediationTask.status != "verified_closed",
            )
        ).all()
        for task in open_tasks:
            task.status = "verified_closed"
            task.closed_scan_id = scan.id
            task.resolution = reason
            task.updated_at = now

        verified_fixed_count += 1
        record_audit_event(
            db,
            actor_id=actor_id,
            project_id=project.id,
            action="finding.verified_fixed",
            target_type="finding",
            target_id=f.id,
            outcome="success",
            metadata={"scan_id": scan.id, "reason": reason},
        )

    db.flush()
    return {
        "created": created_count,
        "updated": updated_count,
        "verified_fixed": verified_fixed_count,
        "reopened": reopened_count,
    }


def list_project_findings(
    db: Session,
    *,
    project_id: str,
    user: User,
    status_filter: str | None = None,
    severity: str | None = None,
    priority: str | None = None,
    search: str | None = None,
    limit: int = 100,
    offset: int = 0,
) -> FindingPage:
    """List prioritized findings for an authorized project."""
    require_project_access(
        db,
        project_id=project_id,
        user=user,
        allowed_roles=ALL_PROJECT_ROLES,
        action_name="finding.list",
    )

    base = select(Finding).where(Finding.project_id == project_id)
    if status_filter:
        base = base.where(Finding.status == status_filter)
    if severity:
        base = base.where(Finding.severity == severity.upper())
    if priority:
        base = base.where(Finding.priority == priority.upper())
    if search:
        pat = f"%{search.strip().lower()}%"
        base = base.where(
            or_(
                func.lower(Finding.title).like(pat),
                func.lower(Finding.finding_key).like(pat),
            )
        )

    all_matching = db.scalars(
        base.order_by(Finding.risk_score.desc(), Finding.updated_at.desc())
    ).all()
    total = len(all_matching)
    paged = all_matching[offset : offset + limit]

    # Project-wide summary counts (unfiltered)
    all_proj = db.scalars(
        select(Finding).where(Finding.project_id == project_id)
    ).all()
    by_status: dict[str, int] = {}
    by_priority: dict[str, int] = {"P1": 0, "P2": 0, "P3": 0, "P4": 0}
    for f in all_proj:
        by_status[f.status] = by_status.get(f.status, 0) + 1
        if f.status in {"open", "in_progress", "resolved_pending_verify"}:
            by_priority[f.priority] = by_priority.get(f.priority, 0) + 1

    emails = _user_email_map(db, {f.assignee_id for f in paged})
    return FindingPage(
        items=[_to_finding_out(f, emails) for f in paged],
        total=total,
        limit=limit,
        offset=offset,
        summary={
            "total_findings": len(all_proj),
            "by_status": by_status,
            "open_by_priority": by_priority,
        },
    )


def _get_finding_authorized(
    db: Session,
    *,
    finding_id: str,
    user: User,
    allowed_roles: set[str] | None = None,
    action_name: str = "finding.read",
) -> Finding:
    finding = db.get(Finding, finding_id)
    if not finding:
        raise AppError(
            status_code=status.HTTP_404_NOT_FOUND,
            code="finding_not_found",
            message="Finding not found.",
        )
    require_project_access(
        db,
        project_id=finding.project_id,
        user=user,
        allowed_roles=allowed_roles or ALL_PROJECT_ROLES,
        action_name=action_name,
    )
    return finding


def get_finding_detail(
    db: Session, *, finding_id: str, user: User
) -> FindingDetailOut:
    """Get full finding detail with risk breakdown, comments, and remediation tasks."""
    finding = _get_finding_authorized(db, finding_id=finding_id, user=user)
    user_ids = {finding.assignee_id}
    for c in finding.comments:
        user_ids.add(c.author_id)
    for t in finding.remediation_tasks:
        user_ids.add(t.assignee_id)
    emails = _user_email_map(db, user_ids)

    base_out = _to_finding_out(finding, emails)
    comments = [
        FindingCommentOut(
            id=c.id,
            finding_id=c.finding_id,
            author_id=c.author_id,
            author_email=emails.get(c.author_id) if c.author_id else None,
            body=c.body,
            created_at=c.created_at,
        )
        for c in sorted(finding.comments, key=lambda x: x.created_at)
    ]
    tasks = [
        _to_task_out(t, emails, finding=finding)
        for t in sorted(finding.remediation_tasks, key=lambda x: x.created_at, reverse=True)
    ]
    return FindingDetailOut(**base_out.model_dump(), comments=comments, remediation_tasks=tasks)


def update_finding_triage(
    db: Session,
    *,
    finding_id: str,
    user: User,
    payload: FindingUpdateRequest,
) -> FindingOut:
    """Update triage status/assignee with strict closure evidence checks (M9)."""
    finding = _get_finding_authorized(
        db,
        finding_id=finding_id,
        user=user,
        allowed_roles={"project_owner", "security_analyst"},
        action_name="finding.triage",
    )

    now = utc_now()
    if payload.assignee_id is not None:
        if payload.assignee_id == "":
            finding.assignee_id = None
        else:
            member = db.scalar(
                select(ProjectMember).where(
                    ProjectMember.project_id == finding.project_id,
                    ProjectMember.user_id == payload.assignee_id,
                )
            )
            if not member:
                raise AppError(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    code="invalid_assignee",
                    message="Assignee must be a member of this project.",
                )
            finding.assignee_id = payload.assignee_id

    if payload.triage_rationale is not None:
        finding.triage_rationale = payload.triage_rationale.strip()

    if payload.status is not None:
        if payload.status == "fixed" and not finding.fixed_in_scan_id:
            raise AppError(
                status_code=status.HTTP_400_BAD_REQUEST,
                code="closure_evidence_required",
                message=(
                    "A finding cannot be closed as 'fixed' without an updated scan verifying "
                    "the component was upgraded or removed. Mark as 'resolved_pending_verify' "
                    "and submit a new scan."
                ),
            )
        if payload.status == "false_positive" and len(finding.triage_rationale) < 5:
            raise AppError(
                status_code=status.HTTP_400_BAD_REQUEST,
                code="rationale_required",
                message="A rationale (min 5 characters) is required to mark a finding as false positive.",
            )
        if payload.status == "accepted_risk":
            if len(finding.triage_rationale) < 5:
                raise AppError(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    code="rationale_required",
                    message="A rationale (min 5 characters) is required to accept risk.",
                )
            exp = _ensure_utc(payload.accepted_risk_expires_at)
            if not exp or exp <= now:
                raise AppError(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    code="expiry_required",
                    message="A future expiration date is required when accepting risk.",
                )
            finding.accepted_risk_expires_at = exp
        elif payload.accepted_risk_expires_at is not None:
            finding.accepted_risk_expires_at = _ensure_utc(payload.accepted_risk_expires_at)

        finding.status = payload.status

    finding.updated_at = now
    record_audit_event(
        db,
        actor_id=user.id,
        project_id=finding.project_id,
        action="finding.triaged",
        target_type="finding",
        target_id=finding.id,
        outcome="success",
        metadata={"status": finding.status, "assignee_id": finding.assignee_id},
    )
    db.commit()
    db.refresh(finding)
    emails = _user_email_map(db, {finding.assignee_id})
    return _to_finding_out(finding, emails)


def add_finding_comment(
    db: Session,
    *,
    finding_id: str,
    user: User,
    body: str,
) -> FindingCommentOut:
    """Add an analyst/owner comment to a finding."""
    finding = _get_finding_authorized(
        db,
        finding_id=finding_id,
        user=user,
        allowed_roles={"project_owner", "security_analyst"},
        action_name="finding.comment",
    )
    comment = FindingComment(
        finding_id=finding.id,
        author_id=user.id,
        body=body.strip(),
    )
    db.add(comment)
    record_audit_event(
        db,
        actor_id=user.id,
        project_id=finding.project_id,
        action="finding.commented",
        target_type="finding",
        target_id=finding.id,
        outcome="success",
    )
    db.commit()
    db.refresh(comment)
    return FindingCommentOut(
        id=comment.id,
        finding_id=comment.finding_id,
        author_id=comment.author_id,
        author_email=user.email,
        body=comment.body,
        created_at=comment.created_at,
    )


def create_remediation_task(
    db: Session,
    *,
    finding_id: str,
    user: User,
    payload: RemediationTaskCreateRequest,
) -> RemediationTaskOut:
    """Create a remediation task for a finding."""
    finding = _get_finding_authorized(
        db,
        finding_id=finding_id,
        user=user,
        allowed_roles={"project_owner", "security_analyst"},
        action_name="remediation.create",
    )

    assignee_id = payload.assignee_id or finding.assignee_id
    if assignee_id:
        member = db.scalar(
            select(ProjectMember).where(
                ProjectMember.project_id == finding.project_id,
                ProjectMember.user_id == assignee_id,
            )
        )
        if not member:
            raise AppError(
                status_code=status.HTTP_400_BAD_REQUEST,
                code="invalid_assignee",
                message="Task assignee must be a project member.",
            )

    default_guidance = finding.explanation_json.get("recommended_action", "")
    task = RemediationTask(
        finding_id=finding.id,
        assignee_id=assignee_id,
        title=(payload.title or f"Remediate: {finding.title}")[:255],
        guidance=(payload.guidance or default_guidance),
        due_date=_ensure_utc(payload.due_date),
        status="open",
    )
    db.add(task)
    if finding.status == "open":
        finding.status = "in_progress"
        finding.updated_at = utc_now()

    record_audit_event(
        db,
        actor_id=user.id,
        project_id=finding.project_id,
        action="remediation.created",
        target_type="finding",
        target_id=finding.id,
        outcome="success",
        metadata={"title": task.title},
    )
    db.commit()
    db.refresh(task)
    emails = _user_email_map(db, {task.assignee_id})
    return _to_task_out(task, emails, finding=finding)


def list_project_remediation_tasks(
    db: Session, *, project_id: str, user: User
) -> list[RemediationTaskOut]:
    """List remediation tasks for an authorized project."""
    require_project_access(
        db,
        project_id=project_id,
        user=user,
        allowed_roles=ALL_PROJECT_ROLES,
        action_name="remediation.list",
    )
    rows = db.execute(
        select(RemediationTask, Finding)
        .join(Finding, Finding.id == RemediationTask.finding_id)
        .where(Finding.project_id == project_id)
        .order_by(RemediationTask.created_at.desc())
    ).all()

    emails = _user_email_map(db, {t.assignee_id for t, _ in rows})
    return [_to_task_out(t, emails, finding=f) for t, f in rows]


def update_remediation_task(
    db: Session,
    *,
    task_id: str,
    user: User,
    payload: RemediationTaskUpdateRequest,
) -> RemediationTaskOut:
    """Update remediation task status or resolution."""
    task = db.get(RemediationTask, task_id)
    if not task:
        raise AppError(
            status_code=status.HTTP_404_NOT_FOUND,
            code="remediation_task_not_found",
            message="Remediation task not found.",
        )
    finding = _get_finding_authorized(
        db,
        finding_id=task.finding_id,
        user=user,
        allowed_roles={"project_owner", "security_analyst"},
        action_name="remediation.update",
    )

    if payload.status == "verified_closed" and not finding.fixed_in_scan_id:
        raise AppError(
            status_code=status.HTTP_400_BAD_REQUEST,
            code="closure_evidence_required",
            message="Cannot mark task verified_closed until a re-scan verifies the fix.",
        )

    if payload.status is not None:
        task.status = payload.status
        if payload.status == "completed" and finding.status in {"open", "in_progress"}:
            finding.status = "resolved_pending_verify"
            finding.updated_at = utc_now()
    if payload.resolution is not None:
        task.resolution = payload.resolution.strip()
    if payload.due_date is not None:
        task.due_date = _ensure_utc(payload.due_date)
    if payload.assignee_id is not None:
        if payload.assignee_id == "":
            task.assignee_id = None
        else:
            member = db.scalar(
                select(ProjectMember).where(
                    ProjectMember.project_id == finding.project_id,
                    ProjectMember.user_id == payload.assignee_id,
                )
            )
            if not member:
                raise AppError(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    code="invalid_assignee",
                    message="Task assignee must be a project member.",
                )
            task.assignee_id = payload.assignee_id

    task.updated_at = utc_now()
    record_audit_event(
        db,
        actor_id=user.id,
        project_id=finding.project_id,
        action="remediation.updated",
        target_type="remediation_task",
        target_id=task.id,
        outcome="success",
        metadata={"status": task.status},
    )
    db.commit()
    db.refresh(task)
    emails = _user_email_map(db, {task.assignee_id})
    return _to_task_out(task, emails, finding=finding)


def compare_project_scans(
    db: Session,
    *,
    project_id: str,
    base_scan_id: str,
    target_scan_id: str,
    user: User,
) -> ScanDiffOut:
    """Compare two scans in the same project for component changes and vulnerability fixes."""
    require_project_access(
        db,
        project_id=project_id,
        user=user,
        allowed_roles=ALL_PROJECT_ROLES,
        action_name="scan.diff",
    )

    base_scan = db.get(Scan, base_scan_id)
    target_scan = db.get(Scan, target_scan_id)
    if (
        not base_scan
        or not target_scan
        or base_scan.project_id != project_id
        or target_scan.project_id != project_id
    ):
        raise AppError(
            status_code=status.HTTP_404_NOT_FOUND,
            code="scan_not_found",
            message="Both scans must exist within the specified project.",
        )

    def _comp_map(scan_id: str) -> dict[tuple[str, str], str]:
        rows = db.execute(
            select(ScanComponent, Component)
            .join(Component, Component.id == ScanComponent.component_id)
            .where(ScanComponent.scan_id == scan_id)
        ).all()
        return {(c.ecosystem, c.package_name): c.version for _sc, c in rows}

    def _vuln_map(scan_id: str) -> dict[str, dict]:
        rows = db.execute(
            select(ComponentVulnerability, Component, Vulnerability)
            .join(Component, Component.id == ComponentVulnerability.component_id)
            .join(Vulnerability, Vulnerability.id == ComponentVulnerability.vulnerability_id)
            .where(ComponentVulnerability.scan_id == scan_id)
        ).all()
        out: dict[str, dict] = {}
        for _cv, c, v in rows:
            canon = _canonical_advisory_id(v)
            key = f"{c.ecosystem}:{c.package_name}:{canon}"
            out[key] = {
                "key": key,
                "ecosystem": c.ecosystem,
                "package_name": c.package_name,
                "version": c.version,
                "advisory_id": canon,
                "severity": v.severity,
            }
        return out

    base_comps = _comp_map(base_scan_id)
    target_comps = _comp_map(target_scan_id)
    upgraded, added, removed = [], [], []

    for pkg_key, old_ver in sorted(base_comps.items()):
        if pkg_key not in target_comps:
            removed.append({"ecosystem": pkg_key[0], "package_name": pkg_key[1], "version": old_ver})
        elif target_comps[pkg_key] != old_ver:
            upgraded.append(
                {
                    "ecosystem": pkg_key[0],
                    "package_name": pkg_key[1],
                    "from_version": old_ver,
                    "to_version": target_comps[pkg_key],
                }
            )
    for pkg_key, new_ver in sorted(target_comps.items()):
        if pkg_key not in base_comps:
            added.append({"ecosystem": pkg_key[0], "package_name": pkg_key[1], "version": new_ver})

    base_vulns = _vuln_map(base_scan_id)
    target_vulns = _vuln_map(target_scan_id)
    fixed = [v for k, v in base_vulns.items() if k not in target_vulns]
    persisting = [v for k, v in target_vulns.items() if k in base_vulns]
    new_v = [v for k, v in target_vulns.items() if k not in base_vulns]

    return ScanDiffOut(
        project_id=project_id,
        base_scan_id=base_scan_id,
        target_scan_id=target_scan_id,
        upgraded_components=upgraded,
        added_components=added,
        removed_components=removed,
        fixed_findings=fixed,
        persisting_findings=persisting,
        new_findings=new_v,
    )


def get_risk_policy(db: Session) -> RiskPolicyOut:
    """Return active risk scoring weights."""
    policy = get_or_create_default_risk_policy(db)
    db.commit()
    return RiskPolicyOut(
        name=policy.name,
        weights=policy.weights_json,
        updated_at=policy.updated_at,
    )


def update_risk_policy(
    db: Session, *, admin_user: User, payload: RiskPolicyUpdateRequest
) -> RiskPolicyOut:
    """Update risk scoring weights (platform_admin only)."""
    weights = payload.model_dump()
    if sum(weights.values()) <= 0:
        raise AppError(
            status_code=status.HTTP_400_BAD_REQUEST,
            code="invalid_weights",
            message="Total risk policy weight must be greater than zero.",
        )
    policy = get_or_create_default_risk_policy(db)
    policy.weights_json = weights
    policy.updated_at = utc_now()
    record_audit_event(
        db,
        actor_id=admin_user.id,
        project_id=None,
        action="admin.risk_policy_updated",
        target_type="risk_policy",
        target_id=policy.id,
        outcome="success",
        metadata={"weights": weights},
    )
    db.commit()
    db.refresh(policy)
    return RiskPolicyOut(
        name=policy.name,
        weights=policy.weights_json,
        updated_at=policy.updated_at,
    )
