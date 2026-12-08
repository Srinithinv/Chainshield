"""Pydantic schemas for organizations, projects, and project membership."""

from datetime import datetime
import ipaddress
import re
from typing import Literal
from urllib.parse import urlparse
from pydantic import BaseModel, Field, field_validator


SUPPORTED_ECOSYSTEMS = {"pip", "npm", "go", "cargo"}
ProjectRole = Literal["project_owner", "security_analyst", "auditor"]
Criticality = Literal["low", "medium", "high", "critical"]
ProjectStatus = Literal["active", "archived"]

SLUG_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")


def _validate_repo_url(value: str | None) -> str | None:
    """Validate optional repository URL and reject local/private targets."""
    if value is None:
        return None
    cleaned = value.strip()
    if not cleaned:
        return None
    parsed = urlparse(cleaned)
    if parsed.scheme != "https" or not parsed.hostname:
        raise ValueError("Repository URL must use https:// and include a valid host.")
    host = parsed.hostname.lower()
    if host in {"localhost", "127.0.0.1", "::1"} or host.endswith(".local"):
        raise ValueError("Local or internal hostnames are not allowed.")
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
            raise ValueError("Private or loopback IP addresses are not allowed.")
    except ValueError as exc:
        if "not allowed" in str(exc):
            raise
    return cleaned


class OrganizationCreateRequest(BaseModel):
    """Create a workspace/organization."""

    name: str = Field(min_length=2, max_length=120)
    slug: str = Field(min_length=2, max_length=120)

    @field_validator("slug")
    @classmethod
    def validate_slug(cls, v: str) -> str:
        cleaned = v.strip().lower()
        if not SLUG_RE.match(cleaned):
            raise ValueError("Slug must contain lowercase letters, numbers, and hyphens only.")
        return cleaned


class OrganizationOut(BaseModel):
    """Organization representation."""

    id: str
    name: str
    slug: str
    created_at: datetime


class ProjectCreateRequest(BaseModel):
    """Create an isolated project."""

    organization_id: str | None = None
    name: str = Field(min_length=2, max_length=120)
    description: str = Field(default="", max_length=2000)
    criticality: Criticality = "medium"
    ecosystems: list[str] = Field(default_factory=lambda: ["pip", "npm"])
    repo_url: str | None = Field(default=None, max_length=500)
    authorized_scope_note: str = Field(default="", max_length=1000)

    @field_validator("ecosystems")
    @classmethod
    def validate_ecosystems(cls, v: list[str]) -> list[str]:
        cleaned = sorted({item.strip().lower() for item in v if item.strip()})
        if not cleaned:
            raise ValueError("At least one supported ecosystem is required.")
        unsupported = set(cleaned) - SUPPORTED_ECOSYSTEMS
        if unsupported:
            raise ValueError(
                f"Unsupported ecosystems: {', '.join(sorted(unsupported))}. "
                f"Supported: {', '.join(sorted(SUPPORTED_ECOSYSTEMS))}."
            )
        return cleaned

    @field_validator("repo_url")
    @classmethod
    def validate_repo(cls, v: str | None) -> str | None:
        return _validate_repo_url(v)


class ProjectUpdateRequest(BaseModel):
    """Update project metadata or archive status (project_owner only)."""

    name: str | None = Field(default=None, min_length=2, max_length=120)
    description: str | None = Field(default=None, max_length=2000)
    criticality: Criticality | None = None
    ecosystems: list[str] | None = None
    repo_url: str | None = Field(default=None, max_length=500)
    authorized_scope_note: str | None = Field(default=None, max_length=1000)
    status: ProjectStatus | None = None

    @field_validator("ecosystems")
    @classmethod
    def validate_ecosystems(cls, v: list[str] | None) -> list[str] | None:
        if v is None:
            return None
        return ProjectCreateRequest.validate_ecosystems(v)

    @field_validator("repo_url")
    @classmethod
    def validate_repo(cls, v: str | None) -> str | None:
        return _validate_repo_url(v)


class ProjectOut(BaseModel):
    """Serialized project summary with caller's effective project role."""

    id: str
    organization_id: str
    name: str
    description: str
    owner_id: str
    criticality: str
    ecosystems: list[str]
    repo_url: str | None
    authorized_scope_note: str
    status: str
    my_role: str
    created_at: datetime


class ProjectPage(BaseModel):
    """Paginated list of accessible projects."""

    items: list[ProjectOut]
    total: int
    limit: int
    offset: int


class MemberUpsertRequest(BaseModel):
    """Add or update a user's role within a project."""

    email: str = Field(min_length=5, max_length=255)
    role: ProjectRole

    @field_validator("email")
    @classmethod
    def normalize_email(cls, v: str) -> str:
        return v.strip().lower()


class ProjectMemberOut(BaseModel):
    """Project member details."""

    user_id: str
    email: str
    full_name: str
    role: str
    created_at: datetime
