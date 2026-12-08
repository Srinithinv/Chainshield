"""Pydantic schemas for authentication, session tokens, and user admin."""

from datetime import datetime
import re
from typing import Literal
from pydantic import BaseModel, Field, field_validator


EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def _normalize_email(value: str) -> str:
    cleaned = value.strip().lower()
    if not EMAIL_PATTERN.match(cleaned):
        raise ValueError("Invalid email format.")
    return cleaned


class RegisterRequest(BaseModel):
    """User registration payload."""

    email: str = Field(min_length=5, max_length=255)
    full_name: str = Field(min_length=2, max_length=120)
    password: str = Field(min_length=8, max_length=128)

    @field_validator("email")
    @classmethod
    def validate_email(cls, v: str) -> str:
        return _normalize_email(v)

    @field_validator("full_name")
    @classmethod
    def validate_full_name(cls, v: str) -> str:
        cleaned = v.strip()
        if len(cleaned) < 2:
            raise ValueError("Full name must be at least 2 characters.")
        return cleaned


class LoginRequest(BaseModel):
    """User credential login payload."""

    email: str = Field(min_length=5, max_length=255)
    password: str = Field(min_length=1, max_length=128)

    @field_validator("email")
    @classmethod
    def validate_email(cls, v: str) -> str:
        return _normalize_email(v)


class RefreshRequest(BaseModel):
    """Refresh token rotation payload."""

    refresh_token: str = Field(min_length=16, max_length=256)


class LogoutRequest(BaseModel):
    """Logout payload to revoke refresh token."""

    refresh_token: str = Field(min_length=16, max_length=256)


class UserPublic(BaseModel):
    """Public user representation (never exposes password hashes)."""

    id: str
    email: str
    full_name: str
    global_role: str
    status: str
    created_at: datetime


class TokenResponse(BaseModel):
    """Authentication token pair and user profile."""

    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int
    user: UserPublic


class OrganizationSummary(BaseModel):
    """Minimal organization info returned in /me."""

    id: str
    name: str
    slug: str


class MembershipSummary(BaseModel):
    """User's project membership summary returned in /me."""

    project_id: str
    project_name: str
    role: str


class MeResponse(BaseModel):
    """Current authenticated user context."""

    user: UserPublic
    organizations: list[OrganizationSummary]
    project_memberships: list[MembershipSummary]


class UpdateUserRoleRequest(BaseModel):
    """Admin request to update a user's global role."""

    global_role: Literal["platform_admin", "member"]


class UpdateUserStatusRequest(BaseModel):
    """Admin request to activate or disable a user account."""

    status: Literal["active", "disabled"]


class UserPage(BaseModel):
    """Paginated user directory for platform administrators."""

    items: list[UserPublic]
    total: int
    limit: int
    offset: int
