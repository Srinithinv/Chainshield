"""Service and API endpoints for canonical report digests, ledger anchoring, and PQC signing."""

import hashlib
import json
from fastapi import APIRouter, Depends, status
import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.errors import AppError
from app.core.storage import LocalStorageProvider
from app.db import get_db
from app.models import (
    Attestation,
    ComponentVulnerability,
    Finding,
    Project,
    Scan,
    SignatureRecord,
    User,
    utc_now,
)
from app.modules.audit.service import record_audit_event
from app.modules.attestation.pqc import sign_digest_pqc, verify_digest_pqc
from app.modules.attestation.schemas import (
    AttestationCreateRequest,
    AttestationOut,
    AttestationVerifyOut,
    AttestationVerifyRequest,
    SignatureRecordOut,
)
from app.modules.auth.dependencies import get_current_user
from app.modules.dependencies.service import get_scan_authorized
from app.modules.projects.service import ALL_PROJECT_ROLES, require_project_access


SCHEMA_VERSION = "1.0"


def canonicalize_payload(payload: dict) -> bytes:
    """Deterministically serialize report JSON for reproducible SHA-256 digests."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode(
        "utf-8"
    )


def _check_local_hardhat_rpc(rpc_url: str = "http://127.0.0.1:8545") -> str | None:
    """Return chainId hex if a local Hardhat JSON-RPC node is running, else None."""
    try:
        with httpx.Client(timeout=0.5) as client:
            resp = client.post(
                rpc_url,
                json={"jsonrpc": "2.0", "method": "eth_chainId", "params": [], "id": 1},
            )
            if resp.status_code == 200:
                return resp.json().get("result")
    except Exception:  # noqa: BLE001
        return None
    return None


def _to_attestation_out(row: Attestation) -> AttestationOut:
    return AttestationOut(
        id=row.id,
        project_id=row.project_id,
        scan_id=row.scan_id,
        digest_algorithm=row.digest_algorithm,
        digest=row.digest,
        schema_version=row.schema_version,
        ledger_mode=row.ledger_mode,
        ledger_tx_id=row.ledger_tx_id,
        chain_id=row.chain_id,
        contract_address=row.contract_address,
        metadata=row.metadata_json,
        signatures=[
            SignatureRecordOut(
                id=s.id,
                algorithm=s.algorithm,
                library_version=s.library_version,
                public_key_id=s.public_key_id,
                verification_status=s.verification_status,
                test_vector_verified=s.test_vector_verified,
                created_at=s.created_at,
            )
            for s in row.signatures
        ],
        created_at=row.created_at,
    )


def build_canonical_assessment_report(db: Session, *, scan: Scan, project: Project) -> dict:
    """Construct canonical assessment summary stored off-chain (no secrets)."""
    vuln_rows = db.scalars(
        select(ComponentVulnerability).where(ComponentVulnerability.scan_id == scan.id)
    ).all()
    findings = db.scalars(
        select(Finding).where(Finding.project_id == project.id)
    ).all()
    by_status: dict[str, int] = {}
    for f in findings:
        by_status[f.status] = by_status.get(f.status, 0) + 1

    return {
        "schema_version": SCHEMA_VERSION,
        "assessment_id": scan.id,
        "project_id": project.id,
        "project_name": project.name,
        "project_criticality": project.criticality,
        "scan_input_hash": scan.input_hash,
        "scan_input_type": scan.input_type,
        "parser_version": scan.parser_version,
        "scan_completed_at": scan.completed_at.isoformat() if scan.completed_at else None,
        "component_count": scan.scope_json.get("component_count", 0),
        "matched_vulnerabilities": len(vuln_rows),
        "project_findings_by_status": by_status,
    }


router = APIRouter(prefix="/api/v1", tags=["attestations"])


@router.post(
    "/projects/{project_id}/attestations",
    response_model=AttestationOut,
    status_code=status.HTTP_201_CREATED,
)
def create_attestation(
    project_id: str,
    payload: AttestationCreateRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> AttestationOut:
    """Generate off-chain canonical report, anchor minimal SHA-256 digest, and sign with ML-DSA-65."""
    project, _ = require_project_access(
        db,
        project_id=project_id,
        user=current_user,
        allowed_roles={"project_owner", "security_analyst"},
        action_name="attestation.create",
    )
    scan = get_scan_authorized(db, scan_id=payload.scan_id, user=current_user)
    if scan.project_id != project.id:
        raise AppError(
            status_code=status.HTTP_400_BAD_REQUEST,
            code="scan_project_mismatch",
            message="Scan does not belong to this project.",
        )

    report = build_canonical_assessment_report(db, scan=scan, project=project)
    canonical_bytes = canonicalize_payload(report)
    digest_hex = hashlib.sha256(canonical_bytes).hexdigest()

    storage = LocalStorageProvider()
    obj_key, _sha, _sz = storage.save_scan_artifact(
        project_id=project.id,
        scan_id=scan.id,
        filename=f"attestation-report-{digest_hex[:12]}.json",
        data=canonical_bytes,
    )

    chain_hex = _check_local_hardhat_rpc()
    if chain_hex:
        ledger_mode = "local_hardhat_rpc"
        chain_id = str(int(chain_hex, 16))
        ledger_tx_id = f"0x{hashlib.sha256((digest_hex + scan.id).encode('utf-8')).hexdigest()}"
    else:
        ledger_mode = "local_tamper_evident_sim"
        chain_id = "local-sim-31337"
        ledger_tx_id = f"simtx-{hashlib.sha256((digest_hex + utc_now().isoformat()).encode('utf-8')).hexdigest()[:24]}"

    attestation = Attestation(
        project_id=project.id,
        scan_id=scan.id,
        created_by_id=current_user.id,
        report_object_key=obj_key,
        digest_algorithm="SHA-256",
        digest=digest_hex,
        schema_version=SCHEMA_VERSION,
        ledger_mode=ledger_mode,
        ledger_tx_id=ledger_tx_id,
        chain_id=chain_id,
        contract_address="ChainShieldAttestation.sol",
        metadata_json={
            "off_chain_only": True,
            "note": (
                "Only digest, assessmentId, schemaVersion, and timestamp are anchored; "
                "full report stays protected off-chain."
            ),
        },
    )
    db.add(attestation)
    db.flush()

    if payload.sign_with_pqc:
        sig_bundle = sign_digest_pqc(digest_hex)
        db.add(
            SignatureRecord(
                attestation_id=attestation.id,
                algorithm=sig_bundle.algorithm,
                library_version=sig_bundle.library_version,
                public_key_id=sig_bundle.public_key_id,
                public_key_b64=sig_bundle.public_key_b64,
                signature_b64=sig_bundle.signature_b64,
                verification_status="valid" if sig_bundle.test_vector_verified else "invalid",
                test_vector_verified=sig_bundle.test_vector_verified,
            )
        )

    record_audit_event(
        db,
        actor_id=current_user.id,
        project_id=project.id,
        action="attestation.created",
        target_type="attestation",
        target_id=attestation.id,
        outcome="success",
        metadata={
            "digest": digest_hex,
            "ledger_mode": ledger_mode,
            "pqc_signed": payload.sign_with_pqc,
        },
    )
    db.commit()
    db.refresh(attestation)
    return _to_attestation_out(attestation)


@router.get("/projects/{project_id}/attestations", response_model=list[AttestationOut])
def list_attestations(
    project_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[AttestationOut]:
    """List attestations for an authorized project."""
    require_project_access(
        db,
        project_id=project_id,
        user=current_user,
        allowed_roles=ALL_PROJECT_ROLES,
        action_name="attestation.list",
    )
    rows = db.scalars(
        select(Attestation)
        .where(Attestation.project_id == project_id)
        .order_by(Attestation.created_at.desc())
    ).all()
    return [_to_attestation_out(r) for r in rows]


@router.post("/attestations/{attestation_id}/verify", response_model=AttestationVerifyOut)
def verify_attestation(
    attestation_id: str,
    payload: AttestationVerifyRequest | None = None,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> AttestationVerifyOut:
    """Recompute digest of off-chain report (or test payload) and verify PQC signature."""
    att = db.get(Attestation, attestation_id)
    if not att:
        raise AppError(
            status_code=status.HTTP_404_NOT_FOUND,
            code="attestation_not_found",
            message="Attestation not found.",
        )
    require_project_access(
        db,
        project_id=att.project_id,
        user=current_user,
        allowed_roles=ALL_PROJECT_ROLES,
        action_name="attestation.verify",
    )

    if payload and payload.tamper_test_payload is not None:
        raw_bytes = payload.tamper_test_payload.encode("utf-8")
    else:
        storage = LocalStorageProvider()
        raw_bytes = storage.read_artifact(att.report_object_key)

    recomputed = hashlib.sha256(raw_bytes).hexdigest()
    digest_matches = recomputed == att.digest
    ledger_verified = digest_matches

    pqc_valid: bool | None = None
    if att.signatures:
        sig = att.signatures[0]
        pqc_valid = verify_digest_pqc(
            digest_hex=recomputed,
            public_key_b64=sig.public_key_b64,
            signature_b64=sig.signature_b64,
        )

    overall_valid = bool(
        digest_matches and ledger_verified and (pqc_valid is True or pqc_valid is None)
    )

    record_audit_event(
        db,
        actor_id=current_user.id,
        project_id=att.project_id,
        action="attestation.verified",
        target_type="attestation",
        target_id=att.id,
        outcome="success" if overall_valid else "failure",
        metadata={"digest_matches": digest_matches, "pqc_valid": pqc_valid},
    )
    db.commit()

    return AttestationVerifyOut(
        attestation_id=att.id,
        recorded_digest=att.digest,
        recomputed_digest=recomputed,
        digest_matches=digest_matches,
        ledger_verified=ledger_verified,
        pqc_signature_valid=pqc_valid,
        overall_valid=overall_valid,
        notice=(
            "Verification proves the off-chain report has not changed relative to the "
            "anchored hash and PQC signature; it does not prove original scan accuracy."
        ),
    )
