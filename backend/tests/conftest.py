"""Shared pytest fixtures for isolated SQLite database and API test client."""

from collections.abc import Generator
from pathlib import Path
import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session, sessionmaker

from app.config import settings
import app.db as app_db
from app.db import Base, build_engine, get_db
import app.main as app_main
from app.main import create_app
from app.modules.auth.service import login_rate_limiter


@pytest.fixture()
def test_db_path(tmp_path: Path) -> Path:
    """Provide an isolated temporary SQLite database path per test."""
    return tmp_path / "test_chainshield.db"


@pytest.fixture()
def client(test_db_path: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Generator[TestClient, None, None]:
    """Provide a FastAPI TestClient wired to an isolated temporary SQLite DB."""
    monkeypatch.setattr(settings, "data_dir", tmp_path / "data")
    monkeypatch.setattr(settings, "jwt_secret", "test-only-secret-key-at-least-32-bytes-long")
    monkeypatch.setattr(settings, "enable_live_osv", False)
    login_rate_limiter.reset()

    test_engine = build_engine(f"sqlite:///{test_db_path.as_posix()}")
    monkeypatch.setattr(app_db, "engine", test_engine)
    monkeypatch.setattr(app_main, "engine", test_engine)
    TestingSessionLocal = sessionmaker(
        bind=test_engine, autoflush=False, autocommit=False, future=True
    )
    Base.metadata.create_all(bind=test_engine)

    app = create_app()

    def override_get_db() -> Generator[Session, None, None]:
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db

    with TestClient(app) as test_client:
        yield test_client

    app.dependency_overrides.clear()
    test_engine.dispose()
