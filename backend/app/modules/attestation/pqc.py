"""Post-quantum cryptographic agility interface using standardized ML-DSA-65 (FIPS 204)."""

import base64
from dataclasses import dataclass
import hashlib
import importlib.metadata
import json
from pathlib import Path
from dilithium_py.ml_dsa import ML_DSA_65

from app.config import settings


PQC_ALGORITHM_ID = "ML-DSA-65 (FIPS 204)"


@dataclass(frozen=True)
class PQCSignatureBundle:
    """Result of signing a canonical digest with ML-DSA-65."""

    algorithm: str
    library_version: str
    public_key_id: str
    public_key_b64: str
    signature_b64: str
    test_vector_verified: bool


def _library_version() -> str:
    try:
        return f"dilithium-py/{importlib.metadata.version('dilithium-py')}"
    except importlib.metadata.PackageNotFoundError:
        return "dilithium-py"


def _dev_key_file() -> Path:
    keys_dir = settings.data_dir / "keys"
    keys_dir.mkdir(parents=True, exist_ok=True)
    return keys_dir / "ml_dsa_65_dev.json"


def _get_or_create_dev_keypair() -> tuple[bytes, bytes, str]:
    """
    Load or generate a non-production local ML-DSA-65 keypair outside entity tables.
    Clearly marked non-production for portfolio prototype use.
    """
    key_path = _dev_key_file()
    if key_path.exists():
        data = json.loads(key_path.read_text(encoding="utf-8"))
        pk = base64.b64decode(data["public_key_b64"])
        sk = base64.b64decode(data["secret_key_b64"])
        return pk, sk, data["public_key_id"]

    pk, sk = ML_DSA_65.keygen()
    pk_id = f"dev-mldsa65-{hashlib.sha256(pk).hexdigest()[:12]}"
    key_path.write_text(
        json.dumps(
            {
                "note": "NON-PRODUCTION LOCAL DEV KEY ONLY",
                "algorithm": PQC_ALGORITHM_ID,
                "public_key_id": pk_id,
                "public_key_b64": base64.b64encode(pk).decode("ascii"),
                "secret_key_b64": base64.b64encode(sk).decode("ascii"),
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    return pk, sk, pk_id


def run_pqc_self_test() -> bool:
    """Verify ML-DSA-65 deterministic sign/verify and tamper rejection."""
    pk, sk, _pk_id = _get_or_create_dev_keypair()
    msg = b"chainshield-ml-dsa-65-self-test-vector"
    sig = ML_DSA_65.sign(sk, msg)
    valid_ok = ML_DSA_65.verify(pk, msg, sig)
    tampered_rejected = not ML_DSA_65.verify(pk, msg + b"-tampered", sig)
    return bool(valid_ok and tampered_rejected)


def sign_digest_pqc(digest_hex: str) -> PQCSignatureBundle:
    """Sign a canonical SHA-256 digest hex string using ML-DSA-65."""
    pk, sk, pk_id = _get_or_create_dev_keypair()
    payload_bytes = digest_hex.encode("ascii")
    sig = ML_DSA_65.sign(sk, payload_bytes)
    tv_ok = ML_DSA_65.verify(pk, payload_bytes, sig)
    return PQCSignatureBundle(
        algorithm=PQC_ALGORITHM_ID,
        library_version=_library_version(),
        public_key_id=pk_id,
        public_key_b64=base64.b64encode(pk).decode("ascii"),
        signature_b64=base64.b64encode(sig).decode("ascii"),
        test_vector_verified=bool(tv_ok),
    )


def verify_digest_pqc(
    *, digest_hex: str, public_key_b64: str, signature_b64: str
) -> bool:
    """Verify an ML-DSA-65 signature over a canonical SHA-256 digest."""
    try:
        pk = base64.b64decode(public_key_b64)
        sig = base64.b64decode(signature_b64)
        return bool(ML_DSA_65.verify(pk, digest_hex.encode("ascii"), sig))
    except Exception:  # noqa: BLE001
        return False
