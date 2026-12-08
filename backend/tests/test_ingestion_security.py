"""Security and validation tests for upload and archive ingestion (M3)."""

import io
import zipfile
import pytest

from app.core.errors import AppError
from app.modules.ingestion.service import (
    MAX_UPLOAD_BYTES,
    validate_and_ingest_upload,
)


def _make_zip(entries: list[tuple[str, bytes, int | None]]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, content, ext_attr in entries:
            info = zipfile.ZipInfo(name)
            info.compress_type = zipfile.ZIP_DEFLATED
            if ext_attr is not None:
                info.external_attr = ext_attr
            zf.writestr(info, content)
    return buf.getvalue()


def test_rejects_empty_oversized_and_unsupported_uploads() -> None:
    with pytest.raises(AppError) as empty_err:
        validate_and_ingest_upload(raw_filename="requirements.txt", data=b"")
    assert empty_err.value.code == "empty_upload"

    with pytest.raises(AppError) as big_err:
        validate_and_ingest_upload(
            raw_filename="requirements.txt",
            data=b"a" * (MAX_UPLOAD_BYTES + 1),
        )
    assert big_err.value.code == "upload_too_large"

    with pytest.raises(AppError) as ext_err:
        validate_and_ingest_upload(raw_filename="payload.exe", data=b"MZ")
    assert ext_err.value.code == "unsupported_extension"

    with pytest.raises(AppError) as bin_err:
        validate_and_ingest_upload(raw_filename="requirements.txt", data=b"flask==3.0.0\x00")
    assert bin_err.value.code == "binary_content_rejected"


def test_rejects_archive_traversal_symlinks_and_zip_bombs() -> None:
    traversal_zip = _make_zip([("../../etc/passwd", b"root:x:0:0", None)])
    with pytest.raises(AppError) as trav_err:
        validate_and_ingest_upload(raw_filename="src.zip", data=traversal_zip)
    assert trav_err.value.code == "unsafe_archive_path"

    symlink_zip = _make_zip([("requirements.txt", b"flask==3.0.0", 0o120777 << 16)])
    with pytest.raises(AppError) as sym_err:
        validate_and_ingest_upload(raw_filename="src.zip", data=symlink_zip)
    assert sym_err.value.code == "unsafe_archive_symlink"

    # Highly compressible repeated zeros triggers compression ratio > 50:1
    bomb_zip = _make_zip([("requirements.txt", b"0" * (2 * 1024 * 1024), None)])
    with pytest.raises(AppError) as bomb_err:
        validate_and_ingest_upload(raw_filename="bomb.zip", data=bomb_zip)
    assert bomb_err.value.code == "archive_bomb_detected"


def test_accepts_safe_archive_with_supported_manifests() -> None:
    safe_zip = _make_zip(
        [
            ("app/requirements.txt", b"Flask==3.0.3\nrequests==2.32.3\n", None),
            ("app/node_modules/ignored/package.json", b'{"name":"ignored"}', None),
            ("app/package.json", b'{"name":"web","dependencies":{"lodash":"4.17.21"}}', None),
        ]
    )
    res = validate_and_ingest_upload(raw_filename="app.zip", data=safe_zip)
    assert res.input_type == "archive"
    assert len(res.documents) == 2
    assert {d.detected_format for d in res.documents} == {"pip_requirements", "npm_package"}
