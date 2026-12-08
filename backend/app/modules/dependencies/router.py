"""REST endpoints for scan submission, status, dependency inventory, and graph."""

from fastapi import (
    APIRouter,
    BackgroundTasks,
    Depends,
    File,
    Header,
    Query,
    UploadFile,
    status,
)
from sqlalchemy.orm import Session

from app.db import get_db
from app.models import User
from app.modules.auth.dependencies import get_current_user
from app.modules.dependencies.schemas import (
    ComponentPage,
    DependencyGraphOut,
    ScanOut,
    ScanPage,
)
from app.modules.dependencies.service import (
    _to_scan_out,
    create_and_dispatch_scan,
    get_scan_authorized,
    get_scan_dependency_graph,
    list_project_scans,
    list_scan_components,
)


router = APIRouter(prefix="/api/v1", tags=["scans"])


@router.post(
    "/projects/{project_id}/scans",
    response_model=ScanOut,
    status_code=status.HTTP_201_CREATED,
)
async def submit_scan(
    project_id: str,
    background_tasks: BackgroundTasks,
    file: UploadFile = File(...),
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ScanOut:
    """Upload a manifest, lockfile, SBOM, or safe zip archive to start a dependency scan."""
    data = await file.read()
    return create_and_dispatch_scan(
        db,
        project_id=project_id,
        user=current_user,
        filename=file.filename or "upload.dat",
        data=data,
        idempotency_key=idempotency_key,
        background_tasks=background_tasks,
    )


@router.get("/projects/{project_id}/scans", response_model=ScanPage)
def get_project_scans(
    project_id: str,
    limit: int = Query(default=25, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ScanPage:
    """List scan history for an authorized project."""
    return list_project_scans(
        db, project_id=project_id, user=current_user, limit=limit, offset=offset
    )


@router.get("/scans/{scan_id}", response_model=ScanOut)
def get_scan(
    scan_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ScanOut:
    """Get scan status, artifacts, and summary."""
    scan = get_scan_authorized(db, scan_id=scan_id, user=current_user)
    return _to_scan_out(scan)


@router.get("/scans/{scan_id}/components", response_model=ComponentPage)
def get_scan_components(
    scan_id: str,
    ecosystem: str | None = Query(default=None),
    direct_only: bool | None = Query(default=None),
    resolution_status: str | None = Query(default=None),
    search: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ComponentPage:
    """List normalized dependency inventory for a scan."""
    return list_scan_components(
        db,
        scan_id=scan_id,
        user=current_user,
        ecosystem=ecosystem,
        direct_only=direct_only,
        resolution_status=resolution_status,
        search=search,
        limit=limit,
        offset=offset,
    )


@router.get("/scans/{scan_id}/graph", response_model=DependencyGraphOut)
def get_scan_graph(
    scan_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> DependencyGraphOut:
    """Return dependency nodes and edges for a scan."""
    return get_scan_dependency_graph(db, scan_id=scan_id, user=current_user)
