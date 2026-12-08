"""Password hashing (Argon2id), JWT tokens, opaque refresh tokens, and rate limiting."""

from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
import hashlib
import secrets
import threading
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, InvalidHashError
import jwt

from app.config import settings


_password_hasher = PasswordHasher()


def hash_password(password: str) -> str:
    """Hash a plaintext password using Argon2id."""
    return _password_hasher.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    """Verify a plaintext password against a stored Argon2id hash."""
    try:
        return _password_hasher.verify(password_hash, password)
    except (VerifyMismatchError, InvalidHashError):
        return False


def create_access_token(
    *,
    user_id: str,
    email: str,
    global_role: str,
    secret: str | None = None,
    expires_minutes: int | None = None,
) -> str:
    """Create a short-lived signed JWT access token."""
    now = datetime.now(timezone.utc)
    ttl = timedelta(minutes=expires_minutes or settings.access_token_expire_minutes)
    payload = {
        "sub": user_id,
        "email": email,
        "role": global_role,
        "type": "access",
        "iss": "chainshield",
        "iat": int(now.timestamp()),
        "exp": int((now + ttl).timestamp()),
    }
    return jwt.encode(payload, secret or settings.get_jwt_secret(), algorithm="HS256")


def decode_access_token(token: str, secret: str | None = None) -> dict:
    """Decode and validate an access JWT token."""
    payload = jwt.decode(
        token,
        secret or settings.get_jwt_secret(),
        algorithms=["HS256"],
        issuer="chainshield",
    )
    if payload.get("type") != "access":
        raise jwt.InvalidTokenError("Invalid token type")
    return payload


def generate_refresh_token() -> str:
    """Generate a high-entropy opaque refresh token."""
    return secrets.token_urlsafe(48)


def hash_token(raw_token: str) -> str:
    """Compute SHA-256 hex digest of an opaque token for safe DB storage."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


class SlidingWindowRateLimiter:
    """Thread-safe in-memory sliding-window rate limiter for auth endpoints."""

    def __init__(self, max_attempts: int, window_seconds: int) -> None:
        self.max_attempts = max_attempts
        self.window_seconds = window_seconds
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key: str, now_ts: float | None = None) -> bool:
        """Record an attempt if below threshold; return False when rate limited."""
        now = now_ts if now_ts is not None else datetime.now(timezone.utc).timestamp()
        cutoff = now - self.window_seconds
        with self._lock:
            bucket = self._hits[key]
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= self.max_attempts:
                return False
            bucket.append(now)
            return True

    def reset(self) -> None:
        """Clear tracked buckets (useful for isolated tests)."""
        with self._lock:
            self._hits.clear()
