"""FastAPI authentication and RBAC dependencies."""

from fastapi import Depends, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
import jwt
from sqlalchemy.orm import Session

from app.core.errors import AppError
from app.core.security import decode_access_token
from app.db import get_db
from app.models import User
from app.modules.audit.service import record_audit_event


_bearer_scheme = HTTPBearer(auto_error=False)


def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer_scheme),
    db: Session = Depends(get_db),
) -> User:
    """Validate Bearer JWT and return the active User."""
    if not credentials or credentials.scheme.lower() != "bearer":
        raise AppError(
            status_code=status.HTTP_401_UNAUTHORIZED,
            code="not_authenticated",
            message="Authentication credentials were not provided.",
        )

    try:
        payload = decode_access_token(credentials.credentials)
    except jwt.ExpiredSignatureError:
        raise AppError(
            status_code=status.HTTP_401_UNAUTHORIZED,
            code="token_expired",
            message="Access token has expired.",
        )
    except jwt.InvalidTokenError:
        raise AppError(
            status_code=status.HTTP_401_UNAUTHORIZED,
            code="invalid_token",
            message="Invalid access token.",
        )

    user_id = payload.get("sub")
    user = db.get(User, user_id) if user_id else None
    if not user or user.status != "active":
        raise AppError(
            status_code=status.HTTP_401_UNAUTHORIZED,
            code="invalid_user",
            message="User account is inactive or does not exist.",
        )
    return user


def require_platform_admin(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> User:
    """Enforce platform_admin global role server-side."""
    if current_user.global_role != "platform_admin":
        record_audit_event(
            db,
            actor_id=current_user.id,
            project_id=None,
            action="admin.access_denied",
            target_type="admin",
            target_id="platform",
            outcome="denied",
            metadata={"global_role": current_user.global_role},
        )
        db.commit()
        raise AppError(
            status_code=status.HTTP_403_FORBIDDEN,
            code="forbidden",
            message="Platform administrator privileges are required.",
        )
    return current_user
