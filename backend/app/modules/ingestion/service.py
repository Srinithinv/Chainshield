"""Safe manifest, SBOM, and zip archive ingestion with traversal and zip-bomb checks."""

from dataclasses import dataclass
import io
import json
from pathlib import PurePosixPath
import stat
import zipfile
from fastapi import status

from app.core.errors import AppError
from app.core.storage import sanitize_filename


MAX_UPLOAD_BYTES = 5 * 1024 * 1024  # 5 MB
MAX_ARCHIVE_UNCOMPRESSED_BYTES = 20 * 1024 * 1024  # 20 MB
MAX_ARCHIVE_ENTRIES = 250
MAX_COMPRESSION_RATIO = 50.0
ALLOWED_EXTENSIONS = {".txt", ".toml", ".json", ".zip", ".mod", ".lock"}


@dataclass(frozen=True)
class IngestedDocument:
    """Single validated manifest or SBOM payload ready for dependency parsing."""

    source_file: str
    detected_format: str  # pip_requirements | pip_pyproject | npm_package | npm_lock | cyclonedx | spdx
    content_bytes: bytes


@dataclass(frozen=True)
class IngestionResult:
    """Validated upload summary containing one or more parseable documents."""

    input_type: str  # manifest | sbom | archive
    safe_filename: str
    documents: list[IngestedDocument]
    warnings: list[str]
    code_snippets: tuple[tuple[str, bytes], ...] = ()


def _detect_single_file_format(filename: str, data: bytes) -> tuple[str, str]:
    """Return (input_type, detected_format) or raise AppError if unsupported/malformed."""
    lower = filename.lower()

    if lower.endswith(".txt"):
        if "requirement" in lower or lower == "requirements.txt":
            _validate_utf8_text(data, filename)
            return "manifest", "pip_requirements"
        # Allow generic .txt only if it parses cleanly as requirements-like text
        _validate_utf8_text(data, filename)
        return "manifest", "pip_requirements"

    if lower.endswith(".mod"):
        _validate_utf8_text(data, filename)
        return "manifest", "go_mod"

    if lower == "cargo.lock" or lower.endswith(".lock"):
        if lower == "cargo.lock" or b"[[package]]" in data:
            _validate_utf8_text(data, filename)
            return "manifest", "cargo_lock"

    if lower == "pyproject.toml" or lower.endswith(".toml"):
        _validate_utf8_text(data, filename)
        return "manifest", "pip_pyproject"

    if lower.endswith(".json"):
        try:
            parsed = json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise AppError(
                status_code=status.HTTP_400_BAD_REQUEST,
                code="invalid_json",
                message=f"File '{filename}' is not valid UTF-8 JSON.",
                details={"reason": str(exc)},
            )
        if not isinstance(parsed, dict):
            raise AppError(
                status_code=status.HTTP_400_BAD_REQUEST,
                code="unsupported_json_structure",
                message=f"JSON file '{filename}' must have a top-level object.",
            )

        if parsed.get("bomFormat") == "CycloneDX":
            return "sbom", "cyclonedx"
        if "spdxVersion" in parsed:
            return "sbom", "spdx"
        if "lockfileVersion" in parsed or lower == "package-lock.json":
            return "manifest", "npm_lock"
        if lower == "package.json" or (
            "name" in parsed and ("dependencies" in parsed or "devDependencies" in parsed)
        ):
            return "manifest", "npm_package"

        raise AppError(
            status_code=status.HTTP_400_BAD_REQUEST,
            code="unsupported_json_format",
            message=(
                f"JSON file '{filename}' is not a recognized CycloneDX SBOM, "
                "SPDX SBOM, package.json, or package-lock.json."
            ),
        )

    raise AppError(
        status_code=status.HTTP_400_BAD_REQUEST,
        code="unsupported_format",
        message=f"Unsupported file format for '{filename}'.",
    )


def _validate_utf8_text(data: bytes, filename: str) -> None:
    if b"\x00" in data:
        raise AppError(
            status_code=status.HTTP_400_BAD_REQUEST,
            code="binary_content_rejected",
            message=f"File '{filename}' contains binary null bytes and was rejected.",
        )
    try:
        data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise AppError(
            status_code=status.HTTP_400_BAD_REQUEST,
            code="invalid_encoding",
            message=f"File '{filename}' must be valid UTF-8 text.",
            details={"reason": str(exc)},
        )


def _is_safe_archive_member_path(member_name: str) -> bool:
    """Reject traversal, absolute paths, drive letters, and backslashes."""
    if not member_name or "\x00" in member_name or "\\" in member_name:
        return False
    if member_name.startswith("/") or (len(member_name) >= 2 and member_name[1] == ":"):
        return False
    parts = PurePosixPath(member_name).parts
    if any(part in {"..", ""} for part in parts):
        return False
    return True


def _is_supported_manifest_entry(member_name: str) -> bool:
    base = PurePosixPath(member_name).name.lower()
    if base in {
        "requirements.txt",
        "pyproject.toml",
        "package.json",
        "package-lock.json",
        "go.mod",
        "cargo.lock",
        "bom.json",
    }:
        return True
    if base.endswith("-requirements.txt") or base.endswith("requirements.txt"):
        return True
    if base.endswith(".cdx.json") or base.endswith(".spdx.json"):
        return True
    return False


def _is_code_inspection_entry(member_name: str) -> bool:
    lower = PurePosixPath(member_name).name.lower()
    return lower.endswith((".py", ".js", ".ts"))


def _extract_archive_documents(data: bytes, filename: str) -> IngestionResult:
    """Validate zip archive safety and extract supported manifest/SBOM files in memory."""
    try:
        zf = zipfile.ZipFile(io.BytesIO(data), mode="r")
    except zipfile.BadZipFile as exc:
        raise AppError(
            status_code=status.HTTP_400_BAD_REQUEST,
            code="invalid_archive",
            message=f"Archive '{filename}' is invalid or corrupted.",
            details={"reason": str(exc)},
        )

    docs: list[IngestedDocument] = []
    warnings: list[str] = []
    code_snippets: list[tuple[str, bytes]] = []
    total_uncompressed = 0

    with zf:
        infos = zf.infolist()
        if len(infos) > MAX_ARCHIVE_ENTRIES:
            raise AppError(
                status_code=status.HTTP_400_BAD_REQUEST,
                code="archive_entry_limit_exceeded",
                message=f"Archive contains too many entries (max {MAX_ARCHIVE_ENTRIES}).",
            )

        for info in infos:
            if not _is_safe_archive_member_path(info.filename):
                raise AppError(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    code="unsafe_archive_path",
                    message=f"Archive contains unsafe path '{info.filename}'.",
                )

            # Reject symlinks
            unix_mode = (info.external_attr >> 16) & 0o170000
            if unix_mode == stat.S_IFLNK:
                raise AppError(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    code="unsafe_archive_symlink",
                    message=f"Archive symlinks are not allowed ('{info.filename}').",
                )

            if info.is_dir():
                continue

            total_uncompressed += info.file_size
            if total_uncompressed > MAX_ARCHIVE_UNCOMPRESSED_BYTES:
                raise AppError(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    code="archive_bomb_detected",
                    message="Archive uncompressed size exceeds safety limit.",
                )

            if info.compress_size > 0 and (info.file_size / info.compress_size) > MAX_COMPRESSION_RATIO:
                raise AppError(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    code="archive_bomb_detected",
                    message=f"Suspicious compression ratio detected for '{info.filename}'.",
                )
            if info.compress_size == 0 and info.file_size > 1024 * 1024:
                raise AppError(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    code="archive_bomb_detected",
                    message=f"Suspicious uncompressed entry '{info.filename}'.",
                )

            # Skip node_modules / .venv directories inside source archives
            parts = {p.lower() for p in PurePosixPath(info.filename).parts}
            if "node_modules" in parts or ".venv" in parts or ".git" in parts:
                continue

            if not _is_supported_manifest_entry(info.filename):
                if _is_code_inspection_entry(info.filename) and len(code_snippets) < 60:
                    entry_bytes = zf.read(info.filename)
                    if len(entry_bytes) <= 256 * 1024:
                        code_snippets.append((info.filename, entry_bytes))
                continue

            entry_bytes = zf.read(info.filename)
            if len(entry_bytes) > MAX_UPLOAD_BYTES:
                warnings.append(f"Skipped '{info.filename}': exceeds 5 MB limit.")
                continue

            try:
                _in_type, fmt = _detect_single_file_format(
                    PurePosixPath(info.filename).name, entry_bytes
                )
                docs.append(
                    IngestedDocument(
                        source_file=info.filename,
                        detected_format=fmt,
                        content_bytes=entry_bytes,
                    )
                )
            except AppError as exc:
                warnings.append(f"Skipped '{info.filename}': {exc.message}")

    if not docs:
        raise AppError(
            status_code=status.HTTP_400_BAD_REQUEST,
            code="no_supported_manifests",
            message=(
                "Archive did not contain any valid supported manifests or SBOMs "
                "(requirements.txt, pyproject.toml, package.json, package-lock.json, go.mod, Cargo.lock, CycloneDX, SPDX)."
            ),
        )

    return IngestionResult(
        input_type="archive",
        safe_filename=filename,
        documents=docs,
        warnings=warnings,
        code_snippets=tuple(code_snippets),
    )


def validate_and_ingest_upload(*, raw_filename: str, data: bytes) -> IngestionResult:
    """Validate upload size, extension, path safety, and extract parseable documents."""
    if not data:
        raise AppError(
            status_code=status.HTTP_400_BAD_REQUEST,
            code="empty_upload",
            message="Uploaded file is empty.",
        )
    if len(data) > MAX_UPLOAD_BYTES:
        raise AppError(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            code="upload_too_large",
            message=f"Upload exceeds maximum allowed size of {MAX_UPLOAD_BYTES // (1024 * 1024)} MB.",
        )

    safe_name = sanitize_filename(raw_filename)
    ext = PurePosixPath(safe_name.lower()).suffix
    if ext not in ALLOWED_EXTENSIONS:
        raise AppError(
            status_code=status.HTTP_400_BAD_REQUEST,
            code="unsupported_extension",
            message=(
                f"Unsupported file extension '{ext}'. "
                f"Allowed: {', '.join(sorted(ALLOWED_EXTENSIONS))}."
            ),
        )

    if ext == ".zip":
        return _extract_archive_documents(data, safe_name)

    input_type, fmt = _detect_single_file_format(safe_name, data)
    return IngestionResult(
        input_type=input_type,
        safe_filename=safe_name,
        documents=[
            IngestedDocument(
                source_file=safe_name,
                detected_format=fmt,
                content_bytes=data,
            )
        ],
        warnings=[],
    )
