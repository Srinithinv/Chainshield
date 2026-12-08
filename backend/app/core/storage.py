"""Protected local object storage abstraction (replaces MinIO in 8 GB laptop profile)."""

import hashlib
from pathlib import Path, PurePosixPath
import re

from app.config import settings
from app.core.errors import AppError
from fastapi import status


SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._-]+")


def sanitize_filename(raw_name: str) -> str:
    """Return a safe single-segment filename without traversal or control characters."""
    if not raw_name or "\x00" in raw_name:
        raise AppError(
            status_code=status.HTTP_400_BAD_REQUEST,
            code="invalid_filename",
            message="Filename is empty or contains invalid characters.",
        )
    # Handle both Windows and POSIX separators before taking basename
    normalized = raw_name.replace("\\", "/")
    base = PurePosixPath(normalized).name
    if not base or base in {".", ".."}:
        raise AppError(
            status_code=status.HTTP_400_BAD_REQUEST,
            code="invalid_filename",
            message="Invalid upload filename.",
        )
    cleaned = SAFE_NAME_RE.sub("_", base).strip("._")
    return cleaned[:120] or "upload.dat"


def sha256_bytes(data: bytes) -> str:
    """Compute SHA-256 hex digest of raw bytes."""
    return hashlib.sha256(data).hexdigest()


class LocalStorageProvider:
    """Stores scan artifacts inside settings.storage_dir with path-escape checks."""

    def __init__(self, root_dir: Path | None = None) -> None:
        self.root_dir = (root_dir or settings.storage_dir).resolve()

    def save_scan_artifact(
        self,
        *,
        project_id: str,
        scan_id: str,
        filename: str,
        data: bytes,
    ) -> tuple[str, str, int]:
        """Persist bytes safely and return (object_key, sha256_hex, size_bytes)."""
        self.root_dir.mkdir(parents=True, exist_ok=True)
        safe_name = sanitize_filename(filename)
        rel_key = f"scans/{project_id}/{scan_id}/{safe_name}"
        target_path = (self.root_dir / rel_key).resolve()

        if not target_path.is_relative_to(self.root_dir):
            raise AppError(
                status_code=status.HTTP_400_BAD_REQUEST,
                code="unsafe_storage_path",
                message="Resolved storage path escaped storage boundary.",
            )

        target_path.parent.mkdir(parents=True, exist_ok=True)
        target_path.write_bytes(data)
        return rel_key, sha256_bytes(data), len(data)

    def read_artifact(self, object_key: str) -> bytes:
        """Read stored artifact bytes safely."""
        target_path = (self.root_dir / object_key).resolve()
        if not target_path.is_relative_to(self.root_dir) or not target_path.is_file():
            raise AppError(
                status_code=status.HTTP_404_NOT_FOUND,
                code="artifact_not_found",
                message="Scan artifact was not found.",
            )
        return target_path.read_bytes()
