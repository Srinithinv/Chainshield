"""Pydantic schemas for evidence integrity, blockchain attestations, and PQC verification."""

from datetime import datetime
from pydantic import BaseModel, Field


class AttestationCreateRequest(BaseModel):
    """Create a canonical evidence attestation + optional PQC signature for a scan."""

    scan_id: str
    sign_with_pqc: bool = True


class SignatureRecordOut(BaseModel):
    """Metadata and verification status of a post-quantum signature."""

    id: str
    algorithm: str
    library_version: str
    public_key_id: str
    verification_status: str
    test_vector_verified: bool
    created_at: datetime


class AttestationOut(BaseModel):
    """Tamper-evident attestation record (off-chain report + minimal hash anchor)."""

    id: str
    project_id: str
    scan_id: str
    digest_algorithm: str
    digest: str
    schema_version: str
    ledger_mode: str
    ledger_tx_id: str
    chain_id: str
    contract_address: str
    metadata: dict
    signatures: list[SignatureRecordOut] = []
    created_at: datetime


class AttestationVerifyRequest(BaseModel):
    """Optional override payload to demonstrate tamper detection."""

    tamper_test_payload: str | None = Field(default=None, max_length=200000)


class AttestationVerifyOut(BaseModel):
    """Result of recomputing SHA-256 digest and verifying ledger + PQC signature."""

    attestation_id: str
    recorded_digest: str
    recomputed_digest: str
    digest_matches: bool
    ledger_verified: bool
    pqc_signature_valid: bool | None
    overall_valid: bool
    notice: str
