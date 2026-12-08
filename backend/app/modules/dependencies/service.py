"""Scan orchestration, component persistence, and dependency graph queries."""

from datetime import timedelta
from fastapi import BackgroundTasks, status
from sqlalchemy import func, or_, select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from app.core.errors import AppError
from app.core.storage import LocalStorageProvider, sha256_bytes
from app.models import (
    Component,
    DependencyEdge,
    Scan,
    ScanArtifact,
    ScanComponent,
    User,
    utc_now,
)
from app.modules.audit.service import record_audit_event
from app.modules.dependencies.normalizer import ComponentKey, ParsedComponent, ParsedEdge, ParsedResult
from app.modules.dependencies.parsers.go_rust_parser import (
    parse_cargo_lock,
    parse_go_mod,
)
from app.modules.dependencies.parsers.npm_parser import (
    parse_package_json,
    parse_package_lock_json,
)
from app.modules.dependencies.parsers.pip_parser import (
    parse_pyproject_toml,
    parse_requirements_txt,
)
from app.modules.dependencies.parsers.sbom_parser import (
    parse_cyclonedx_json,
    parse_spdx_json,
)
from app.modules.dependencies.schemas import (
    ComponentOut,
    ComponentPage,
    DependencyGraphOut,
    GraphEdgeOut,
    GraphNodeOut,
    ScanArtifactOut,
    ScanOut,
    ScanPage,
)
from app.modules.ingestion.service import IngestedDocument, validate_and_ingest_upload
from app.modules.projects.service import ALL_PROJECT_ROLES, require_project_access


PARSER_VERSION = "chainshield-parser/0.2.0"

_FORMAT_PARSERS = {
    "pip_requirements": parse_requirements_txt,
    "pip_pyproject": parse_pyproject_toml,
    "npm_package": parse_package_json,
    "npm_lock": parse_package_lock_json,
    "go_mod": parse_go_mod,
    "cargo_lock": parse_cargo_lock,
    "cyclonedx": parse_cyclonedx_json,
    "spdx": parse_spdx_json,
}


def _to_scan_out(scan: Scan) -> ScanOut:
    return ScanOut(
        id=scan.id,
        project_id=scan.project_id,
        input_type=scan.input_type,
        input_hash=scan.input_hash,
        status=scan.status,
        parser_version=scan.parser_version,
        started_at=scan.started_at,
        completed_at=scan.completed_at,
        created_at=scan.created_at,
        error_message=scan.error_message,
        scope=scan.scope_json,
        artifacts=[
            ScanArtifactOut(
                id=a.id,
                original_filename=a.original_filename,
                artifact_type=a.artifact_type,
                checksum=a.checksum,
                size=a.size,
                retention_until=a.retention_until,
            )
            for a in scan.artifacts
        ],
    )


def _get_or_create_component(db: Session, item: ParsedComponent) -> Component:
    existing = db.scalar(
        select(Component).where(
            Component.ecosystem == item.ecosystem,
            Component.package_name == item.package_name,
            Component.version == item.version,
        )
    )
    if existing:
        return existing

    comp = Component(
        ecosystem=item.ecosystem,
        package_name=item.package_name,
        version=item.version,
        purl=item.purl,
        metadata_json=item.metadata,
    )
    db.add(comp)
    db.flush()
    return comp


def process_scan_job(
    *,
    scan_id: str,
    documents: list[IngestedDocument],
    initial_warnings: list[str],
    bind_engine: Engine,
    code_snippets: tuple[tuple[str, bytes], ...] = (),
) -> None:
    """In-process async worker that parses ingested manifests/SBOMs into DB entities."""
    SessionFactory = sessionmaker(bind=bind_engine, autoflush=False, autocommit=False, future=True)
    db = SessionFactory()
    try:
        scan = db.get(Scan, scan_id)
        if not scan:
            return

        scan.status = "running"
        scan.started_at = utc_now()
        db.commit()

        all_warnings = list(initial_warnings)
        parsed_formats: list[str] = []
        source_files: list[str] = []
        behavioral_signals = []
        try:
            from app.modules.ml_anomaly.static_inspector import inspect_code_artifacts

            behavioral_signals = inspect_code_artifacts(documents, code_snippets)
        except Exception:  # noqa: BLE001
            behavioral_signals = []
        comp_id_by_key: dict[ComponentKey, str] = {}
        seen_scan_comps: set[tuple[str, str]] = set()  # (component_id, source_file)
        seen_edges: set[tuple[str | None, str, str]] = set()  # (parent_id, child_id, source_file)

        total_components = 0
        direct_count = 0
        unresolved_count = 0

        for doc in documents:
            parser_fn = _FORMAT_PARSERS.get(doc.detected_format)
            if not parser_fn:
                all_warnings.append(
                    f"No parser registered for format '{doc.detected_format}' ({doc.source_file})."
                )
                continue

            parsed_formats.append(doc.detected_format)
            source_files.append(doc.source_file)
            parsed: ParsedResult = parser_fn(doc.content_bytes, doc.source_file)
            all_warnings.extend(parsed.warnings)

            for item in parsed.components:
                comp = _get_or_create_component(db, item)
                comp_id_by_key[item.key] = comp.id
                sc_sig = (comp.id, item.source_file)
                if sc_sig in seen_scan_comps:
                    continue
                seen_scan_comps.add(sc_sig)
                db.add(
                    ScanComponent(
                        scan_id=scan.id,
                        component_id=comp.id,
                        direct_flag=item.direct_flag,
                        depth=item.depth,
                        source_file=item.source_file,
                        resolution_status=item.resolution_status,
                        license_id=item.license_id,
                        raw_spec=item.raw_spec,
                    )
                )
                total_components += 1
                if item.direct_flag:
                    direct_count += 1
                if item.resolution_status == "unresolved":
                    unresolved_count += 1

            for edge in parsed.edges:
                child_id = comp_id_by_key.get(edge.child_key)
                if not child_id:
                    continue
                parent_id = (
                    comp_id_by_key.get(edge.parent_key)
                    if edge.parent_key is not None
                    else None
                )
                edge_sig = (parent_id, child_id, edge.source_file)
                if edge_sig in seen_edges:
                    continue
                seen_edges.add(edge_sig)
                db.add(
                    DependencyEdge(
                        scan_id=scan.id,
                        parent_component_id=parent_id,
                        child_component_id=child_id,
                        depth=edge.depth,
                        direct_flag=edge.direct_flag,
                        source_file=edge.source_file,
                    )
                )

        scan.scope_json = {
            **scan.scope_json,
            "detected_formats": sorted(set(parsed_formats)),
            "source_files": source_files,
            "component_count": total_components,
            "direct_count": direct_count,
            "transitive_count": max(0, total_components - direct_count),
            "unresolved_count": unresolved_count,
            "behavioral_signals": behavioral_signals,
            "behavioral_signal_count": len(behavioral_signals),
            "warnings": all_warnings[:100],
        }
        db.commit()

        # Run Phase 3 vulnerability intelligence enrichment before marking scan completed
        try:
            from app.modules.vulnerabilities.service import enrich_scan_vulnerabilities

            enrich_scan_vulnerabilities(
                db, scan=scan, actor_id=scan.created_by_id, force_refresh=False
            )
            db.refresh(scan)
        except Exception as enrich_exc:  # noqa: BLE001
            db.rollback()
            scan = db.get(Scan, scan_id)
            if scan:
                scan.scope_json = {
                    **scan.scope_json,
                    "enrichment_warnings": [
                        f"Vulnerability enrichment failed: {type(enrich_exc).__name__}"
                    ],
                }

        if scan:
            scan.status = "completed"
            scan.completed_at = utc_now()
            record_audit_event(
                db,
                actor_id=scan.created_by_id,
                project_id=scan.project_id,
                action="scan.completed",
                target_type="scan",
                target_id=scan.id,
                outcome="success",
                metadata={
                    "component_count": total_components,
                    "unresolved_count": unresolved_count,
                    "vulnerability_count": scan.scope_json.get("vulnerability_count", 0),
                },
            )
            try:
                from app.modules.reporting.service import notify_project_members

                vuln_cnt = int(scan.scope_json.get("vulnerability_count", 0))
                sev_counts = scan.scope_json.get("severity_counts", {})
                crit_or_high = int(sev_counts.get("CRITICAL", 0)) + int(sev_counts.get("HIGH", 0))
                notify_project_members(
                    db,
                    project_id=scan.project_id,
                    category="critical_finding" if crit_or_high > 0 else "scan_completed",
                    title=f"Scan completed: {scan.scope_json.get('filename', scan.input_type)}",
                    message=f"Discovered {total_components} components and matched {vuln_cnt} advisories ({crit_or_high} CRITICAL/HIGH).",
                )
            except Exception:  # noqa: BLE001
                pass
            db.commit()
    except Exception as exc:  # noqa: BLE001
        db.rollback()
        failed_scan = db.get(Scan, scan_id)
        if failed_scan:
            failed_scan.status = "failed"
            failed_scan.completed_at = utc_now()
            failed_scan.error_message = str(exc)[:500]
            record_audit_event(
                db,
                actor_id=failed_scan.created_by_id,
                project_id=failed_scan.project_id,
                action="scan.failed",
                target_type="scan",
                target_id=failed_scan.id,
                outcome="failure",
                metadata={"error": str(exc)[:200]},
            )
            db.commit()
    finally:
        db.close()


def create_and_dispatch_scan(
    db: Session,
    *,
    project_id: str,
    user: User,
    filename: str,
    data: bytes,
    idempotency_key: str | None,
    background_tasks: BackgroundTasks,
) -> ScanOut:
    """Validate upload, persist scan/artifact, and queue async dependency parsing."""
    project, _ = require_project_access(
        db,
        project_id=project_id,
        user=user,
        allowed_roles={"project_owner", "security_analyst"},
        action_name="scan.create",
    )

    clean_idem = idempotency_key.strip()[:120] if idempotency_key else None
    if clean_idem:
        existing_scan = db.scalar(
            select(Scan).where(
                Scan.project_id == project.id,
                Scan.idempotency_key == clean_idem,
            )
        )
        if existing_scan:
            return _to_scan_out(existing_scan)

    ingested = validate_and_ingest_upload(raw_filename=filename, data=data)
    input_hash = sha256_bytes(data)

    scan = Scan(
        project_id=project.id,
        created_by_id=user.id,
        input_type=ingested.input_type,
        input_hash=input_hash,
        idempotency_key=clean_idem,
        status="queued",
        parser_version=PARSER_VERSION,
        scope_json={
            "filename": ingested.safe_filename,
            "document_count": len(ingested.documents),
        },
    )
    db.add(scan)
    db.flush()

    storage = LocalStorageProvider()
    obj_key, checksum, size = storage.save_scan_artifact(
        project_id=project.id,
        scan_id=scan.id,
        filename=ingested.safe_filename,
        data=data,
    )
    db.add(
        ScanArtifact(
            scan_id=scan.id,
            object_key=obj_key,
            original_filename=ingested.safe_filename,
            artifact_type=ingested.input_type,
            checksum=checksum,
            size=size,
            retention_until=utc_now() + timedelta(days=90),
        )
    )
    record_audit_event(
        db,
        actor_id=user.id,
        project_id=project.id,
        action="scan.created",
        target_type="scan",
        target_id=scan.id,
        outcome="success",
        metadata={
            "filename": ingested.safe_filename,
            "input_type": ingested.input_type,
            "checksum": checksum,
        },
    )
    db.commit()
    db.refresh(scan)

    bind_engine = db.get_bind()
    background_tasks.add_task(
        process_scan_job,
        scan_id=scan.id,
        documents=ingested.documents,
        initial_warnings=ingested.warnings,
        bind_engine=bind_engine,
        code_snippets=ingested.code_snippets,
    )
    return _to_scan_out(scan)


def list_project_scans(
    db: Session,
    *,
    project_id: str,
    user: User,
    limit: int = 25,
    offset: int = 0,
) -> ScanPage:
    """List scans for a project (project member only)."""
    require_project_access(
        db,
        project_id=project_id,
        user=user,
        allowed_roles=ALL_PROJECT_ROLES,
        action_name="scan.list",
    )
    total = (
        db.scalar(select(func.count(Scan.id)).where(Scan.project_id == project_id)) or 0
    )
    scans = db.scalars(
        select(Scan)
        .where(Scan.project_id == project_id)
        .order_by(Scan.created_at.desc())
        .limit(limit)
        .offset(offset)
    ).all()
    return ScanPage(
        items=[_to_scan_out(s) for s in scans],
        total=total,
        limit=limit,
        offset=offset,
    )


def get_scan_authorized(db: Session, *, scan_id: str, user: User) -> Scan:
    """Fetch a scan and enforce project-level membership."""
    scan = db.get(Scan, scan_id)
    if not scan:
        raise AppError(
            status_code=status.HTTP_404_NOT_FOUND,
            code="scan_not_found",
            message="Scan not found.",
        )
    require_project_access(
        db,
        project_id=scan.project_id,
        user=user,
        allowed_roles=ALL_PROJECT_ROLES,
        action_name="scan.read",
    )
    return scan


def list_scan_components(
    db: Session,
    *,
    scan_id: str,
    user: User,
    ecosystem: str | None = None,
    direct_only: bool | None = None,
    resolution_status: str | None = None,
    search: str | None = None,
    limit: int = 100,
    offset: int = 0,
) -> ComponentPage:
    """Return filtered dependency inventory for an authorized scan."""
    scan = get_scan_authorized(db, scan_id=scan_id, user=user)

    base = (
        select(ScanComponent, Component)
        .join(Component, Component.id == ScanComponent.component_id)
        .where(ScanComponent.scan_id == scan.id)
    )
    count_stmt = (
        select(func.count(ScanComponent.id))
        .join(Component, Component.id == ScanComponent.component_id)
        .where(ScanComponent.scan_id == scan.id)
    )

    if ecosystem:
        eco_clean = ecosystem.strip().lower()
        base = base.where(Component.ecosystem == eco_clean)
        count_stmt = count_stmt.where(Component.ecosystem == eco_clean)
    if direct_only is not None:
        base = base.where(ScanComponent.direct_flag.is_(direct_only))
        count_stmt = count_stmt.where(ScanComponent.direct_flag.is_(direct_only))
    if resolution_status:
        base = base.where(ScanComponent.resolution_status == resolution_status)
        count_stmt = count_stmt.where(ScanComponent.resolution_status == resolution_status)
    if search:
        pattern = f"%{search.strip().lower()}%"
        cond = or_(
            func.lower(Component.package_name).like(pattern),
            func.lower(Component.purl).like(pattern),
        )
        base = base.where(cond)
        count_stmt = count_stmt.where(cond)

    total = db.scalar(count_stmt) or 0
    rows = db.execute(
        base.order_by(ScanComponent.depth.asc(), Component.package_name.asc())
        .limit(limit)
        .offset(offset)
    ).all()

    items = [
        ComponentOut(
            component_id=comp.id,
            ecosystem=comp.ecosystem,
            package_name=comp.package_name,
            version=comp.version,
            purl=comp.purl,
            direct_flag=sc.direct_flag,
            depth=sc.depth,
            source_file=sc.source_file,
            resolution_status=sc.resolution_status,
            license_id=sc.license_id,
            raw_spec=sc.raw_spec,
            metadata=comp.metadata_json,
        )
        for sc, comp in rows
    ]

    summary = {
        "component_count": scan.scope_json.get("component_count", total),
        "direct_count": scan.scope_json.get("direct_count", 0),
        "transitive_count": scan.scope_json.get("transitive_count", 0),
        "unresolved_count": scan.scope_json.get("unresolved_count", 0),
    }
    return ComponentPage(
        items=items,
        total=total,
        limit=limit,
        offset=offset,
        summary=summary,
    )


def get_scan_dependency_graph(
    db: Session, *, scan_id: str, user: User
) -> DependencyGraphOut:
    """Return dependency nodes and edges for visualization."""
    scan = get_scan_authorized(db, scan_id=scan_id, user=user)

    node_rows = db.execute(
        select(ScanComponent, Component)
        .join(Component, Component.id == ScanComponent.component_id)
        .where(ScanComponent.scan_id == scan.id)
        .order_by(ScanComponent.depth.asc(), Component.package_name.asc())
    ).all()

    nodes_by_id: dict[str, GraphNodeOut] = {}
    for sc, comp in node_rows:
        existing = nodes_by_id.get(comp.id)
        if not existing:
            nodes_by_id[comp.id] = GraphNodeOut(
                id=comp.id,
                ecosystem=comp.ecosystem,
                package_name=comp.package_name,
                version=comp.version,
                purl=comp.purl,
                direct_flag=sc.direct_flag,
                depth=sc.depth,
                resolution_status=sc.resolution_status,
            )
        else:
            existing.direct_flag = existing.direct_flag or sc.direct_flag
            existing.depth = min(existing.depth, sc.depth)

    edge_rows = db.scalars(
        select(DependencyEdge)
        .where(DependencyEdge.scan_id == scan.id)
        .order_by(DependencyEdge.depth.asc())
    ).all()

    return DependencyGraphOut(
        scan_id=scan.id,
        nodes=list(nodes_by_id.values()),
        edges=[
            GraphEdgeOut(
                parent_component_id=e.parent_component_id,
                child_component_id=e.child_component_id,
                depth=e.depth,
                direct_flag=e.direct_flag,
                source_file=e.source_file,
            )
            for e in edge_rows
        ],
    )
