"""REST endpoints for authentication, current session context, and user admin."""

from fastapi import APIRouter, Depends, Query, Request, status
from sqlalchemy.orm import Session

from app.db import get_db
from app.models import User
from app.modules.auth.dependencies import get_current_user, require_platform_admin
from app.modules.auth.schemas import (
    LoginRequest,
    LogoutRequest,
    MeResponse,
    RefreshRequest,
    RegisterRequest,
    TokenResponse,
    UpdateUserRoleRequest,
    UpdateUserStatusRequest,
    UserPage,
    UserPublic,
)
from app.modules.auth.service import (
    get_me_context,
    list_users_admin,
    login_user,
    logout_user,
    refresh_session,
    register_user,
    update_user_role,
    update_user_status,
)


router = APIRouter(prefix="/api/v1", tags=["auth"])


@router.post("/auth/register", response_model=TokenResponse, status_code=status.HTTP_201_CREATED)
def register(payload: RegisterRequest, db: Session = Depends(get_db)) -> TokenResponse:
    """Register a new user account."""
    return register_user(
        db,
        email=payload.email,
        full_name=payload.full_name,
        password=payload.password,
    )


@router.post("/auth/login", response_model=TokenResponse)
def login(
    payload: LoginRequest,
    request: Request,
    db: Session = Depends(get_db),
) -> TokenResponse:
    """Authenticate user and return access + refresh tokens."""
    client_ip = request.client.host if request.client else "unknown"
    return login_user(
        db,
        email=payload.email,
        password=payload.password,
        client_ip=client_ip,
    )


@router.post("/auth/refresh", response_model=TokenResponse)
def refresh(payload: RefreshRequest, db: Session = Depends(get_db)) -> TokenResponse:
    """Rotate a valid refresh token and issue a fresh token pair."""
    return refresh_session(db, raw_refresh_token=payload.refresh_token)


@router.post("/auth/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(
    payload: LogoutRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> None:
    """Revoke the user's refresh token."""
    logout_user(db, user=current_user, raw_refresh_token=payload.refresh_token)


@router.get("/me", response_model=MeResponse)
def read_me(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> MeResponse:
    """Return current authenticated user, organizations, and project memberships."""
    return get_me_context(db, user=current_user)


@router.get("/users", response_model=UserPage)
def list_users(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    _admin: User = Depends(require_platform_admin),
    db: Session = Depends(get_db),
) -> UserPage:
    """List registered users (platform_admin only)."""
    return list_users_admin(db, limit=limit, offset=offset)


@router.patch("/users/{user_id}/role", response_model=UserPublic)
def patch_user_role(
    user_id: str,
    payload: UpdateUserRoleRequest,
    admin: User = Depends(require_platform_admin),
    db: Session = Depends(get_db),
) -> UserPublic:
    """Update a user's global role (platform_admin only)."""
    return update_user_role(
        db,
        admin_user=admin,
        target_user_id=user_id,
        new_role=payload.global_role,
    )


@router.patch("/users/{user_id}/status", response_model=UserPublic)
def patch_user_status(
    user_id: str,
    payload: UpdateUserStatusRequest,
    admin: User = Depends(require_platform_admin),
    db: Session = Depends(get_db),
) -> UserPublic:
    """Activate or disable a user account (platform_admin only)."""
    return update_user_status(
        db,
        admin_user=admin,
        target_user_id=user_id,
        new_status=payload.status,
    )
