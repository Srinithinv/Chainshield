"""REST endpoints for organizations, projects, project members, and project audit logs."""

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy.orm import Session

from app.db import get_db
from app.models import User
from app.modules.audit.schemas import AuditEventPage
from app.modules.audit.service import list_audit_events
from app.modules.auth.dependencies import get_current_user
from app.modules.projects.schemas import (
    MemberUpsertRequest,
    OrganizationCreateRequest,
    OrganizationOut,
    ProjectCreateRequest,
    ProjectMemberOut,
    ProjectOut,
    ProjectPage,
    ProjectStatus,
    ProjectUpdateRequest,
)
from app.modules.projects.service import (
    ALL_PROJECT_ROLES,
    create_organization,
    create_project,
    list_organizations,
    list_project_members,
    list_user_projects,
    remove_project_member,
    require_project_access,
    update_project,
    upsert_project_member,
)


router = APIRouter(prefix="/api/v1", tags=["projects"])


@router.post(
    "/organizations",
    response_model=OrganizationOut,
    status_code=status.HTTP_201_CREATED,
)
def create_org(
    payload: OrganizationCreateRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> OrganizationOut:
    """Create a new workspace organization."""
    return create_organization(db, user=current_user, payload=payload)


@router.get("/organizations", response_model=list[OrganizationOut])
def get_orgs(
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[OrganizationOut]:
    """List workspace organizations."""
    return list_organizations(db)


@router.post("/projects", response_model=ProjectOut, status_code=status.HTTP_201_CREATED)
def create_new_project(
    payload: ProjectCreateRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ProjectOut:
    """Create a project and assign creator as project_owner."""
    return create_project(db, user=current_user, payload=payload)


@router.get("/projects", response_model=ProjectPage)
def get_projects(
    status_filter: ProjectStatus | None = Query(default=None, alias="status"),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ProjectPage:
    """List projects accessible to the authenticated user."""
    return list_user_projects(
        db,
        user=current_user,
        status_filter=status_filter,
        limit=limit,
        offset=offset,
    )


@router.get("/projects/{project_id}", response_model=ProjectOut)
def get_project(
    project_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ProjectOut:
    """Get project details (project member only)."""
    project, membership = require_project_access(
        db,
        project_id=project_id,
        user=current_user,
        allowed_roles=ALL_PROJECT_ROLES,
        action_name="project.read",
    )
    return ProjectOut(
        id=project.id,
        organization_id=project.organization_id,
        name=project.name,
        description=project.description,
        owner_id=project.owner_id,
        criticality=project.criticality,
        ecosystems=project.ecosystem_config_json,
        repo_url=project.repo_url,
        authorized_scope_note=project.authorized_scope_note,
        status=project.status,
        my_role=membership.role,
        created_at=project.created_at,
    )


@router.patch("/projects/{project_id}", response_model=ProjectOut)
def patch_project(
    project_id: str,
    payload: ProjectUpdateRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ProjectOut:
    """Update or archive a project (project_owner only)."""
    return update_project(db, project_id=project_id, user=current_user, payload=payload)


@router.get("/projects/{project_id}/members", response_model=list[ProjectMemberOut])
def get_members(
    project_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[ProjectMemberOut]:
    """List project members (project member only)."""
    return list_project_members(db, project_id=project_id, user=current_user)


@router.post("/projects/{project_id}/members", response_model=ProjectMemberOut)
def add_or_update_member(
    project_id: str,
    payload: MemberUpsertRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ProjectMemberOut:
    """Add or update a member's role in a project (project_owner only)."""
    return upsert_project_member(
        db,
        project_id=project_id,
        actor=current_user,
        target_email=payload.email,
        role=payload.role,
    )


@router.delete(
    "/projects/{project_id}/members/{user_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
def delete_member(
    project_id: str,
    user_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> None:
    """Remove a member from a project (project_owner only)."""
    remove_project_member(
        db, project_id=project_id, actor=current_user, target_user_id=user_id
    )


@router.get("/projects/{project_id}/audit-events", response_model=AuditEventPage)
def get_project_audit_events(
    project_id: str,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> AuditEventPage:
    """View project-scoped append-only audit events (project member only)."""
    require_project_access(
        db,
        project_id=project_id,
        user=current_user,
        allowed_roles=ALL_PROJECT_ROLES,
        action_name="project.audit_read",
    )
    return list_audit_events(db, project_id=project_id, limit=limit, offset=offset)
