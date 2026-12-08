"""Authentication, refresh-token rotation, and user administration service."""

from datetime import datetime, timedelta, timezone
from fastapi import status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.config import settings
from app.core.errors import AppError
from app.core.security import (
    SlidingWindowRateLimiter,
    create_access_token,
    generate_refresh_token,
    hash_password,
    hash_token,
    verify_password,
)
from app.models import Organization, Project, ProjectMember, RefreshToken, User
from app.modules.audit.service import record_audit_event
from app.modules.auth.schemas import (
    MeResponse,
    MembershipSummary,
    OrganizationSummary,
    TokenResponse,
    UserPage,
    UserPublic,
)


login_rate_limiter = SlidingWindowRateLimiter(
    max_attempts=settings.login_rate_limit_max_attempts,
    window_seconds=settings.login_rate_limit_window_seconds,
)


def to_user_public(user: User) -> UserPublic:
    """Convert ORM User to public schema without sensitive fields."""
    return UserPublic(
        id=user.id,
        email=user.email,
        full_name=user.full_name,
        global_role=user.global_role,
        status=user.status,
        created_at=user.created_at,
    )


def _ensure_utc(dt: datetime) -> datetime:
    """Normalize naive SQLite timestamps to UTC-aware datetimes."""
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


def _issue_token_pair(db: Session, user: User) -> TokenResponse:
    """Create access JWT + persisted hashed refresh token for user."""
    raw_refresh = generate_refresh_token()
    expires_at = datetime.now(timezone.utc) + timedelta(
        days=settings.refresh_token_expire_days
    )
    db.add(
        RefreshToken(
            user_id=user.id,
            token_hash=hash_token(raw_refresh),
            expires_at=expires_at,
        )
    )
    access_token = create_access_token(
        user_id=user.id,
        email=user.email,
        global_role=user.global_role,
    )
    return TokenResponse(
        access_token=access_token,
        refresh_token=raw_refresh,
        expires_in=settings.access_token_expire_minutes * 60,
        user=to_user_public(user),
    )


def register_user(
    db: Session,
    *,
    email: str,
    full_name: str,
    password: str,
) -> TokenResponse:
    """Register a new user. First registered user becomes platform_admin."""
    existing = db.scalar(select(User).where(User.email == email))
    if existing:
        raise AppError(
            status_code=status.HTTP_409_CONFLICT,
            code="email_already_registered",
            message="An account with this email already exists.",
        )

    user_count = db.scalar(select(func.count(User.id))) or 0
    global_role = "platform_admin" if user_count == 0 else "member"

    user = User(
        email=email,
        full_name=full_name,
        password_hash=hash_password(password),
        global_role=global_role,
        status="active",
    )
    db.add(user)
    db.flush()

    default_org = db.scalar(select(Organization).where(Organization.slug == "default"))
    if not default_org:
        db.add(
            Organization(
                name="Default Workspace",
                slug="default",
                settings_json={"profile": "laptop-safe"},
            )
        )

    record_audit_event(
        db,
        actor_id=user.id,
        project_id=None,
        action="auth.register",
        target_type="user",
        target_id=user.id,
        outcome="success",
        metadata={"global_role": global_role},
    )
    tokens = _issue_token_pair(db, user)
    db.commit()
    return tokens


def login_user(
    db: Session,
    *,
    email: str,
    password: str,
    client_ip: str,
) -> TokenResponse:
    """Authenticate user credentials with rate limiting and Argon2id verification."""
    limiter_key = f"{client_ip}:{email}"
    if not login_rate_limiter.allow(limiter_key):
        record_audit_event(
            db,
            actor_id=None,
            project_id=None,
            action="auth.login_rate_limited",
            target_type="user",
            target_id=email,
            outcome="denied",
            metadata={"client_ip": client_ip},
        )
        db.commit()
        raise AppError(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            code="rate_limited",
            message="Too many login attempts. Please wait and try again.",
        )

    user = db.scalar(select(User).where(User.email == email))
    if not user or not verify_password(password, user.password_hash):
        record_audit_event(
            db,
            actor_id=user.id if user else None,
            project_id=None,
            action="auth.login",
            target_type="user",
            target_id=user.id if user else email,
            outcome="failure",
            metadata={"reason": "invalid_credentials", "client_ip": client_ip},
        )
        db.commit()
        raise AppError(
            status_code=status.HTTP_401_UNAUTHORIZED,
            code="invalid_credentials",
            message="Invalid email or password.",
        )

    if user.status != "active":
        record_audit_event(
            db,
            actor_id=user.id,
            project_id=None,
            action="auth.login",
            target_type="user",
            target_id=user.id,
            outcome="denied",
            metadata={"reason": "account_disabled"},
        )
        db.commit()
        raise AppError(
            status_code=status.HTTP_403_FORBIDDEN,
            code="account_disabled",
            message="This user account is disabled.",
        )

    record_audit_event(
        db,
        actor_id=user.id,
        project_id=None,
        action="auth.login",
        target_type="user",
        target_id=user.id,
        outcome="success",
        metadata={"client_ip": client_ip},
    )
    tokens = _issue_token_pair(db, user)
    db.commit()
    return tokens


def refresh_session(db: Session, *, raw_refresh_token: str) -> TokenResponse:
    """Rotate refresh token; revoke all user tokens if reuse is detected."""
    token_record = db.scalar(
        select(RefreshToken).where(RefreshToken.token_hash == hash_token(raw_refresh_token))
    )
    if not token_record:
        raise AppError(
            status_code=status.HTTP_401_UNAUTHORIZED,
            code="invalid_refresh_token",
            message="Invalid refresh token.",
        )

    now = datetime.now(timezone.utc)
    if token_record.revoked_at is not None:
        # Refresh token reuse detected -> revoke all active sessions for safety.
        active_tokens = db.scalars(
            select(RefreshToken).where(
                RefreshToken.user_id == token_record.user_id,
                RefreshToken.revoked_at.is_(None),
            )
        ).all()
        for tok in active_tokens:
            tok.revoked_at = now
        record_audit_event(
            db,
            actor_id=token_record.user_id,
            project_id=None,
            action="auth.refresh_reuse_detected",
            target_type="user",
            target_id=token_record.user_id,
            outcome="denied",
            metadata={"revoked_sessions": len(active_tokens)},
        )
        db.commit()
        raise AppError(
            status_code=status.HTTP_401_UNAUTHORIZED,
            code="refresh_token_reused",
            message="Refresh token has already been used. All sessions revoked.",
        )

    if _ensure_utc(token_record.expires_at) <= now:
        token_record.revoked_at = now
        db.commit()
        raise AppError(
            status_code=status.HTTP_401_UNAUTHORIZED,
            code="refresh_token_expired",
            message="Refresh token has expired.",
        )

    user = db.get(User, token_record.user_id)
    if not user or user.status != "active":
        raise AppError(
            status_code=status.HTTP_401_UNAUTHORIZED,
            code="invalid_user",
            message="User account is inactive or missing.",
        )

    token_record.revoked_at = now
    record_audit_event(
        db,
        actor_id=user.id,
        project_id=None,
        action="auth.refresh",
        target_type="user",
        target_id=user.id,
        outcome="success",
    )
    tokens = _issue_token_pair(db, user)
    db.commit()
    return tokens


def logout_user(db: Session, *, user: User, raw_refresh_token: str) -> None:
    """Revoke the supplied refresh token for the authenticated user."""
    token_record = db.scalar(
        select(RefreshToken).where(
            RefreshToken.token_hash == hash_token(raw_refresh_token),
            RefreshToken.user_id == user.id,
        )
    )
    if token_record and token_record.revoked_at is None:
        token_record.revoked_at = datetime.now(timezone.utc)

    record_audit_event(
        db,
        actor_id=user.id,
        project_id=None,
        action="auth.logout",
        target_type="user",
        target_id=user.id,
        outcome="success",
    )
    db.commit()


def get_me_context(db: Session, *, user: User) -> MeResponse:
    """Return user profile, available organizations, and project memberships."""
    orgs = db.scalars(select(Organization).order_by(Organization.name.asc())).all()
    membership_rows = db.execute(
        select(ProjectMember, Project)
        .join(Project, Project.id == ProjectMember.project_id)
        .where(ProjectMember.user_id == user.id)
        .order_by(Project.created_at.desc())
    ).all()

    return MeResponse(
        user=to_user_public(user),
        organizations=[
            OrganizationSummary(id=o.id, name=o.name, slug=o.slug) for o in orgs
        ],
        project_memberships=[
            MembershipSummary(
                project_id=pm.project_id,
                project_name=proj.name,
                role=pm.role,
            )
            for pm, proj in membership_rows
        ],
    )


def list_users_admin(db: Session, *, limit: int = 50, offset: int = 0) -> UserPage:
    """Return paginated list of users for platform administrators."""
    total = db.scalar(select(func.count(User.id))) or 0
    rows = db.scalars(
        select(User).order_by(User.created_at.asc()).limit(limit).offset(offset)
    ).all()
    return UserPage(
        items=[to_user_public(u) for u in rows],
        total=total,
        limit=limit,
        offset=offset,
    )


def _count_other_active_admins(db: Session, exclude_user_id: str) -> int:
    return (
        db.scalar(
            select(func.count(User.id)).where(
                User.global_role == "platform_admin",
                User.status == "active",
                User.id != exclude_user_id,
            )
        )
        or 0
    )


def update_user_role(
    db: Session,
    *,
    admin_user: User,
    target_user_id: str,
    new_role: str,
) -> UserPublic:
    """Update a user's global role, preserving at least one active admin."""
    target = db.get(User, target_user_id)
    if not target:
        raise AppError(
            status_code=status.HTTP_404_NOT_FOUND,
            code="user_not_found",
            message="User not found.",
        )

    if (
        target.global_role == "platform_admin"
        and new_role != "platform_admin"
        and _count_other_active_admins(db, target.id) == 0
    ):
        raise AppError(
            status_code=status.HTTP_400_BAD_REQUEST,
            code="last_admin_protected",
            message="Cannot demote the last active platform administrator.",
        )

    previous_role = target.global_role
    target.global_role = new_role
    record_audit_event(
        db,
        actor_id=admin_user.id,
        project_id=None,
        action="admin.user_role_updated",
        target_type="user",
        target_id=target.id,
        outcome="success",
        metadata={"previous_role": previous_role, "new_role": new_role},
    )
    db.commit()
    db.refresh(target)
    return to_user_public(target)


def update_user_status(
    db: Session,
    *,
    admin_user: User,
    target_user_id: str,
    new_status: str,
) -> UserPublic:
    """Activate or disable a user account, revoking sessions on disable."""
    target = db.get(User, target_user_id)
    if not target:
        raise AppError(
            status_code=status.HTTP_404_NOT_FOUND,
            code="user_not_found",
            message="User not found.",
        )

    if (
        target.global_role == "platform_admin"
        and new_status == "disabled"
        and _count_other_active_admins(db, target.id) == 0
    ):
        raise AppError(
            status_code=status.HTTP_400_BAD_REQUEST,
            code="last_admin_protected",
            message="Cannot disable the last active platform administrator.",
        )

    previous_status = target.status
    target.status = new_status
    if new_status == "disabled":
        now = datetime.now(timezone.utc)
        active_tokens = db.scalars(
            select(RefreshToken).where(
                RefreshToken.user_id == target.id,
                RefreshToken.revoked_at.is_(None),
            )
        ).all()
        for tok in active_tokens:
            tok.revoked_at = now

    record_audit_event(
        db,
        actor_id=admin_user.id,
        project_id=None,
        action="admin.user_status_updated",
        target_type="user",
        target_id=target.id,
        outcome="success",
        metadata={"previous_status": previous_status, "new_status": new_status},
    )
    db.commit()
    db.refresh(target)
    return to_user_public(target)
