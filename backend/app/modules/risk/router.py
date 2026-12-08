"""REST endpoints for findings, risk policy, remediation tasks, and scan diff."""

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy.orm import Session

from app.db import get_db
from app.models import User
from app.modules.auth.dependencies import get_current_user, require_platform_admin
from app.modules.risk.schemas import (
    FindingCommentCreateRequest,
    FindingCommentOut,
    FindingDetailOut,
    FindingOut,
    FindingPage,
    FindingStatus,
    FindingUpdateRequest,
    RemediationTaskCreateRequest,
    RemediationTaskOut,
    RemediationTaskUpdateRequest,
    RiskPolicyOut,
    RiskPolicyUpdateRequest,
    ScanDiffOut,
)
from app.modules.risk.service import (
    add_finding_comment,
    compare_project_scans,
    create_remediation_task,
    get_finding_detail,
    get_risk_policy,
    list_project_findings,
    list_project_remediation_tasks,
    update_finding_triage,
    update_remediation_task,
    update_risk_policy,
)


router = APIRouter(prefix="/api/v1", tags=["risk_and_remediation"])


@router.get("/projects/{project_id}/findings", response_model=FindingPage)
def get_project_findings(
    project_id: str,
    status_filter: FindingStatus | None = Query(default=None, alias="status"),
    severity: str | None = Query(default=None),
    priority: str | None = Query(default=None),
    search: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> FindingPage:
    """List prioritized findings for an authorized project."""
    return list_project_findings(
        db,
        project_id=project_id,
        user=current_user,
        status_filter=status_filter,
        severity=severity,
        priority=priority,
        search=search,
        limit=limit,
        offset=offset,
    )


@router.get("/findings/{finding_id}", response_model=FindingDetailOut)
def get_finding(
    finding_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> FindingDetailOut:
    """Get finding details, explainable risk breakdown, comments, and remediation tasks."""
    return get_finding_detail(db, finding_id=finding_id, user=current_user)


@router.patch("/findings/{finding_id}", response_model=FindingOut)
def patch_finding(
    finding_id: str,
    payload: FindingUpdateRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> FindingOut:
    """Triage a finding (status, assignment, rationale, risk acceptance expiry)."""
    return update_finding_triage(
        db, finding_id=finding_id, user=current_user, payload=payload
    )


@router.post(
    "/findings/{finding_id}/comments",
    response_model=FindingCommentOut,
    status_code=status.HTTP_201_CREATED,
)
def post_finding_comment(
    finding_id: str,
    payload: FindingCommentCreateRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> FindingCommentOut:
    """Add a comment to a finding."""
    return add_finding_comment(
        db, finding_id=finding_id, user=current_user, body=payload.body
    )


@router.post(
    "/findings/{finding_id}/remediation",
    response_model=RemediationTaskOut,
    status_code=status.HTTP_201_CREATED,
)
def post_remediation_task(
    finding_id: str,
    payload: RemediationTaskCreateRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> RemediationTaskOut:
    """Create a remediation task for a finding."""
    return create_remediation_task(
        db, finding_id=finding_id, user=current_user, payload=payload
    )


@router.get(
    "/projects/{project_id}/remediation",
    response_model=list[RemediationTaskOut],
)
def get_remediation_board(
    project_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[RemediationTaskOut]:
    """List remediation tasks for an authorized project."""
    return list_project_remediation_tasks(db, project_id=project_id, user=current_user)


@router.patch("/remediation/{task_id}", response_model=RemediationTaskOut)
def patch_remediation_task(
    task_id: str,
    payload: RemediationTaskUpdateRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> RemediationTaskOut:
    """Update remediation task status, owner, due date, or resolution."""
    return update_remediation_task(
        db, task_id=task_id, user=current_user, payload=payload
    )


@router.get("/projects/{project_id}/scan-diff", response_model=ScanDiffOut)
def get_scan_diff(
    project_id: str,
    base_scan_id: str = Query(...),
    target_scan_id: str = Query(...),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ScanDiffOut:
    """Compare two scans within a project to show upgraded components and fixed findings."""
    return compare_project_scans(
        db,
        project_id=project_id,
        base_scan_id=base_scan_id,
        target_scan_id=target_scan_id,
        user=current_user,
    )


@router.get("/risk-policy", response_model=RiskPolicyOut)
def read_risk_policy(
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> RiskPolicyOut:
    """Read current contextual risk scoring weights."""
    return get_risk_policy(db)


@router.put("/admin/risk-policy", response_model=RiskPolicyOut)
def put_risk_policy(
    payload: RiskPolicyUpdateRequest,
    admin_user: User = Depends(require_platform_admin),
    db: Session = Depends(get_db),
) -> RiskPolicyOut:
    """Update risk scoring policy weights (platform_admin only)."""
    return update_risk_policy(db, admin_user=admin_user, payload=payload)
