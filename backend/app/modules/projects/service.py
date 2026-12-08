"""Service layer for organizations, project isolation, RBAC, and membership."""

from fastapi import status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.errors import AppError
from app.models import Organization, Project, ProjectMember, User
from app.modules.audit.service import record_audit_event
from app.modules.projects.schemas import (
    OrganizationCreateRequest,
    OrganizationOut,
    ProjectCreateRequest,
    ProjectMemberOut,
    ProjectOut,
    ProjectPage,
    ProjectUpdateRequest,
)


ALL_PROJECT_ROLES = {"project_owner", "security_analyst", "auditor"}


def _to_project_out(project: Project, my_role: str) -> ProjectOut:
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
        my_role=my_role,
        created_at=project.created_at,
    )


def require_project_access(
    db: Session,
    *,
    project_id: str,
    user: User,
    allowed_roles: set[str] | None = None,
    action_name: str = "project.access",
) -> tuple[Project, ProjectMember]:
    """Enforce project existence, membership isolation, and role permissions."""
    project = db.get(Project, project_id)
    if not project:
        raise AppError(
            status_code=status.HTTP_404_NOT_FOUND,
            code="project_not_found",
            message="Project not found.",
        )

    membership = db.scalar(
        select(ProjectMember).where(
            ProjectMember.project_id == project_id,
            ProjectMember.user_id == user.id,
        )
    )
    if not membership:
        record_audit_event(
            db,
            actor_id=user.id,
            project_id=project.id,
            action=f"{action_name}_denied",
            target_type="project",
            target_id=project.id,
            outcome="denied",
            metadata={"reason": "not_project_member"},
        )
        db.commit()
        raise AppError(
            status_code=status.HTTP_403_FORBIDDEN,
            code="project_access_denied",
            message="You do not have access to this project.",
        )

    permitted = allowed_roles or ALL_PROJECT_ROLES
    if membership.role not in permitted:
        record_audit_event(
            db,
            actor_id=user.id,
            project_id=project.id,
            action=f"{action_name}_denied",
            target_type="project",
            target_id=project.id,
            outcome="denied",
            metadata={
                "reason": "insufficient_project_role",
                "role": membership.role,
                "required": sorted(permitted),
            },
        )
        db.commit()
        raise AppError(
            status_code=status.HTTP_403_FORBIDDEN,
            code="insufficient_project_role",
            message="Your role in this project does not permit this action.",
        )

    return project, membership


def create_organization(
    db: Session, *, user: User, payload: OrganizationCreateRequest
) -> OrganizationOut:
    """Create a new workspace organization."""
    existing = db.scalar(select(Organization).where(Organization.slug == payload.slug))
    if existing:
        raise AppError(
            status_code=status.HTTP_409_CONFLICT,
            code="organization_slug_exists",
            message="An organization with this slug already exists.",
        )
    org = Organization(name=payload.name.strip(), slug=payload.slug, settings_json={})
    db.add(org)
    db.flush()
    record_audit_event(
        db,
        actor_id=user.id,
        project_id=None,
        action="organization.created",
        target_type="organization",
        target_id=org.id,
        outcome="success",
        metadata={"slug": org.slug},
    )
    db.commit()
    db.refresh(org)
    return OrganizationOut(
        id=org.id, name=org.name, slug=org.slug, created_at=org.created_at
    )


def list_organizations(db: Session) -> list[OrganizationOut]:
    """List workspace organizations."""
    orgs = db.scalars(select(Organization).order_by(Organization.name.asc())).all()
    return [
        OrganizationOut(id=o.id, name=o.name, slug=o.slug, created_at=o.created_at)
        for o in orgs
    ]


def create_project(
    db: Session, *, user: User, payload: ProjectCreateRequest
) -> ProjectOut:
    """Create an isolated project and assign creator as project_owner."""
    if payload.organization_id:
        org = db.get(Organization, payload.organization_id)
    else:
        org = db.scalar(select(Organization).where(Organization.slug == "default"))
        if not org:
            org = Organization(name="Default Workspace", slug="default", settings_json={})
            db.add(org)
            db.flush()

    if not org:
        raise AppError(
            status_code=status.HTTP_404_NOT_FOUND,
            code="organization_not_found",
            message="Organization not found.",
        )

    project = Project(
        organization_id=org.id,
        name=payload.name.strip(),
        description=payload.description.strip(),
        owner_id=user.id,
        criticality=payload.criticality,
        ecosystem_config_json=payload.ecosystems,
        repo_url=payload.repo_url,
        authorized_scope_note=payload.authorized_scope_note.strip(),
        status="active",
    )
    db.add(project)
    db.flush()

    db.add(
        ProjectMember(
            project_id=project.id,
            user_id=user.id,
            role="project_owner",
        )
    )

    record_audit_event(
        db,
        actor_id=user.id,
        project_id=project.id,
        action="project.created",
        target_type="project",
        target_id=project.id,
        outcome="success",
        metadata={"name": project.name, "ecosystems": project.ecosystem_config_json},
    )
    db.commit()
    db.refresh(project)
    return _to_project_out(project, "project_owner")


def list_user_projects(
    db: Session,
    *,
    user: User,
    status_filter: str | None = None,
    limit: int = 50,
    offset: int = 0,
) -> ProjectPage:
    """List only projects where the authenticated user is a member."""
    base_stmt = (
        select(Project, ProjectMember.role)
        .join(ProjectMember, ProjectMember.project_id == Project.id)
        .where(ProjectMember.user_id == user.id)
    )
    count_stmt = (
        select(func.count(Project.id))
        .join(ProjectMember, ProjectMember.project_id == Project.id)
        .where(ProjectMember.user_id == user.id)
    )
    if status_filter:
        base_stmt = base_stmt.where(Project.status == status_filter)
        count_stmt = count_stmt.where(Project.status == status_filter)

    total = db.scalar(count_stmt) or 0
    rows = db.execute(
        base_stmt.order_by(Project.created_at.desc()).limit(limit).offset(offset)
    ).all()

    return ProjectPage(
        items=[_to_project_out(proj, role) for proj, role in rows],
        total=total,
        limit=limit,
        offset=offset,
    )


def update_project(
    db: Session,
    *,
    project_id: str,
    user: User,
    payload: ProjectUpdateRequest,
) -> ProjectOut:
    """Update project configuration (project_owner only)."""
    project, membership = require_project_access(
        db,
        project_id=project_id,
        user=user,
        allowed_roles={"project_owner"},
        action_name="project.update",
    )

    changes: dict[str, str | list[str] | None] = {}
    if payload.name is not None:
        project.name = payload.name.strip()
        changes["name"] = project.name
    if payload.description is not None:
        project.description = payload.description.strip()
        changes["description"] = "updated"
    if payload.criticality is not None:
        project.criticality = payload.criticality
        changes["criticality"] = project.criticality
    if payload.ecosystems is not None:
        project.ecosystem_config_json = payload.ecosystems
        changes["ecosystems"] = project.ecosystem_config_json
    if "repo_url" in payload.model_fields_set:
        project.repo_url = payload.repo_url
        changes["repo_url"] = project.repo_url
    if payload.authorized_scope_note is not None:
        project.authorized_scope_note = payload.authorized_scope_note.strip()
        changes["authorized_scope_note"] = "updated"
    if payload.status is not None:
        project.status = payload.status
        changes["status"] = project.status

    record_audit_event(
        db,
        actor_id=user.id,
        project_id=project.id,
        action="project.updated",
        target_type="project",
        target_id=project.id,
        outcome="success",
        metadata={"changes": changes},
    )
    db.commit()
    db.refresh(project)
    return _to_project_out(project, membership.role)


def list_project_members(
    db: Session, *, project_id: str, user: User
) -> list[ProjectMemberOut]:
    """List members of a project (any project member may view)."""
    require_project_access(
        db,
        project_id=project_id,
        user=user,
        allowed_roles=ALL_PROJECT_ROLES,
        action_name="project.members_read",
    )
    rows = db.execute(
        select(ProjectMember, User)
        .join(User, User.id == ProjectMember.user_id)
        .where(ProjectMember.project_id == project_id)
        .order_by(ProjectMember.created_at.asc())
    ).all()

    return [
        ProjectMemberOut(
            user_id=u.id,
            email=u.email,
            full_name=u.full_name,
            role=pm.role,
            created_at=pm.created_at,
        )
        for pm, u in rows
    ]


def _count_other_owners(db: Session, project_id: str, exclude_user_id: str) -> int:
    return (
        db.scalar(
            select(func.count(ProjectMember.id)).where(
                ProjectMember.project_id == project_id,
                ProjectMember.role == "project_owner",
                ProjectMember.user_id != exclude_user_id,
            )
        )
        or 0
    )


def upsert_project_member(
    db: Session,
    *,
    project_id: str,
    actor: User,
    target_email: str,
    role: str,
) -> ProjectMemberOut:
    """Add or update a project member's role (project_owner only)."""
    project, _ = require_project_access(
        db,
        project_id=project_id,
        user=actor,
        allowed_roles={"project_owner"},
        action_name="project.member_upsert",
    )

    target_user = db.scalar(select(User).where(User.email == target_email))
    if not target_user or target_user.status != "active":
        raise AppError(
            status_code=status.HTTP_404_NOT_FOUND,
            code="target_user_not_found",
            message="Active user with that email was not found.",
        )

    existing = db.scalar(
        select(ProjectMember).where(
            ProjectMember.project_id == project.id,
            ProjectMember.user_id == target_user.id,
        )
    )
    if existing:
        if (
            existing.role == "project_owner"
            and role != "project_owner"
            and _count_other_owners(db, project.id, target_user.id) == 0
        ):
            raise AppError(
                status_code=status.HTTP_400_BAD_REQUEST,
                code="last_project_owner_protected",
                message="Cannot demote the sole remaining project owner.",
            )
        previous_role = existing.role
        existing.role = role
        member = existing
        action = "project.member_role_updated"
        meta = {"target_email": target_user.email, "previous_role": previous_role, "new_role": role}
    else:
        member = ProjectMember(
            project_id=project.id,
            user_id=target_user.id,
            role=role,
        )
        db.add(member)
        action = "project.member_added"
        meta = {"target_email": target_user.email, "role": role}

    record_audit_event(
        db,
        actor_id=actor.id,
        project_id=project.id,
        action=action,
        target_type="project_member",
        target_id=target_user.id,
        outcome="success",
        metadata=meta,
    )
    db.commit()
    db.refresh(member)
    return ProjectMemberOut(
        user_id=target_user.id,
        email=target_user.email,
        full_name=target_user.full_name,
        role=member.role,
        created_at=member.created_at,
    )


def remove_project_member(
    db: Session,
    *,
    project_id: str,
    actor: User,
    target_user_id: str,
) -> None:
    """Remove a member from a project (project_owner only)."""
    project, _ = require_project_access(
        db,
        project_id=project_id,
        user=actor,
        allowed_roles={"project_owner"},
        action_name="project.member_remove",
    )

    membership = db.scalar(
        select(ProjectMember).where(
            ProjectMember.project_id == project.id,
            ProjectMember.user_id == target_user_id,
        )
    )
    if not membership:
        raise AppError(
            status_code=status.HTTP_404_NOT_FOUND,
            code="member_not_found",
            message="Project member not found.",
        )

    if (
        membership.role == "project_owner"
        and _count_other_owners(db, project.id, target_user_id) == 0
    ):
        raise AppError(
            status_code=status.HTTP_400_BAD_REQUEST,
            code="last_project_owner_protected",
            message="Cannot remove the sole remaining project owner.",
        )

    db.delete(membership)
    record_audit_event(
        db,
        actor_id=actor.id,
        project_id=project.id,
        action="project.member_removed",
        target_type="project_member",
        target_id=target_user_id,
        outcome="success",
    )
    db.commit()
