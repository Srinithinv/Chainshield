"""FastAPI application entry point for ChainShield."""

from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.config import settings
from app.core.errors import register_error_handlers
from app.db import Base, engine
import app.models  # noqa: F401 - register ORM models
from app.modules.attestation.service import router as attestation_router
from app.modules.audit.router import router as admin_audit_router
from app.modules.auth.router import router as auth_router
from app.modules.dependencies.router import router as dependencies_router
from app.modules.ml_anomaly.service import router as ml_anomaly_router
from app.modules.projects.router import router as projects_router
from app.modules.quantum_lab.service import router as quantum_lab_router
from app.modules.reporting.service import router as reporting_router
from app.modules.risk.router import router as risk_router
from app.modules.validation.service import router as validation_router
from app.modules.vulnerabilities.router import router as vulnerabilities_router


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Initialize local workspace directories and schema on startup."""
    settings.ensure_local_dirs()
    Base.metadata.create_all(bind=engine)
    yield


def create_app() -> FastAPI:
    """Create and configure the FastAPI application."""
    app = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        description=(
            "ChainShield modular API (8 GB RAM laptop-safe profile). "
            "Core workflows operate independently of optional ML, blockchain, and quantum modules."
        ),
        lifespan=lifespan,
    )

    register_error_handlers(app)

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type"],
    )

    app.include_router(auth_router)
    app.include_router(projects_router)
    app.include_router(dependencies_router)
    app.include_router(vulnerabilities_router)
    app.include_router(risk_router)
    app.include_router(ml_anomaly_router)
    app.include_router(validation_router)
    app.include_router(attestation_router)
    app.include_router(quantum_lab_router)
    app.include_router(reporting_router)
    app.include_router(admin_audit_router)

    @app.get("/api/v1/health", tags=["system"])
    def health_check() -> dict:
        """Return API readiness and optional module availability flags."""
        settings.ensure_local_dirs()
        return {
            "status": "ok",
            "service": settings.app_name,
            "version": settings.app_version,
            "phase": "phase-8-complete",
            "profile": "laptop-safe-sqlite",
            "storage_ready": settings.storage_dir.is_dir(),
            "optional_modules": {
                "ml": settings.enable_ml,
                "validation": settings.enable_validation,
                "blockchain": settings.enable_blockchain,
                "pqc": settings.enable_pqc,
                "quantum": settings.enable_quantum,
            },
        }

    return app


app = create_app()
