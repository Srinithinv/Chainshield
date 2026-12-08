"""Application configuration for ChainShield (8 GB RAM laptop-safe profile)."""

from pathlib import Path
import secrets
from pydantic_settings import BaseSettings, SettingsConfigDict


BACKEND_DIR = Path(__file__).resolve().parent.parent
PROJECT_ROOT = BACKEND_DIR.parent


class Settings(BaseSettings):
    """Runtime settings loaded from environment variables or defaults."""

    app_name: str = "ChainShield API"
    app_version: str = "1.0.0"
    env: str = "development"
    api_host: str = "127.0.0.1"
    api_port: int = 8000
    cors_origins: list[str] = [
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ]
    data_dir: Path = PROJECT_ROOT / "data"
    database_url: str | None = None

    # Authentication & session settings
    jwt_secret: str | None = None
    access_token_expire_minutes: int = 15
    refresh_token_expire_days: int = 7
    login_rate_limit_max_attempts: int = 10
    login_rate_limit_window_seconds: int = 60

    # Vulnerability intelligence settings
    enable_live_osv: bool = True
    osv_api_base_url: str = "https://api.osv.dev/v1"
    osv_timeout_seconds: float = 6.0
    advisory_cache_ttl_hours: int = 12

    # Optional module feature flags (must degrade gracefully when False)
    enable_ml: bool = True
    enable_validation: bool = True
    enable_blockchain: bool = True
    enable_pqc: bool = True
    enable_quantum: bool = True

    model_config = SettingsConfigDict(
        env_prefix="CHAINSHIELD_",
        env_file=str(BACKEND_DIR / ".env"),
        extra="ignore",
    )

    @property
    def db_path(self) -> Path:
        """Path to the local SQLite database file."""
        return self.data_dir / "chainshield.db"

    @property
    def effective_database_url(self) -> str:
        """Return configured database URL or default local SQLite path."""
        if self.database_url:
            return self.database_url
        return f"sqlite:///{self.db_path.as_posix()}"

    @property
    def storage_dir(self) -> Path:
        """Path to local artifact/SBOM/report storage."""
        return self.data_dir / "storage"

    def get_jwt_secret(self) -> str:
        """Return JWT signing secret; generate a local dev key file if unset in development."""
        if self.jwt_secret:
            return self.jwt_secret
        if self.env != "development":
            raise RuntimeError(
                "CHAINSHIELD_JWT_SECRET must be set outside development."
            )
        self.ensure_local_dirs()
        secret_file = self.data_dir / ".dev_jwt_secret"
        if secret_file.exists():
            return secret_file.read_text(encoding="utf-8").strip()
        generated = secrets.token_hex(32)
        secret_file.write_text(generated, encoding="utf-8")
        return generated

    def ensure_local_dirs(self) -> None:
        """Create local data directories without touching external system paths."""
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.storage_dir.mkdir(parents=True, exist_ok=True)


settings = Settings()
