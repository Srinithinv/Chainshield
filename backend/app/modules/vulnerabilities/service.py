"""Vulnerability enrichment, deduplication, and query service (M5)."""

import httpx
from sqlalchemy import delete, func, or_, select
from sqlalchemy.orm import Session

from app.models import (
    AdvisoryCache,
    Component,
    ComponentVulnerability,
    ConnectorState,
    Scan,
    ScanComponent,
    User,
    Vulnerability,
)
from app.modules.audit.service import record_audit_event
from app.modules.dependencies.service import get_scan_authorized
from app.modules.projects.service import require_project_access
from app.modules.vulnerabilities.kev_connector import (
    match_kev_entry,
    sync_kev_catalog,
)
from app.modules.vulnerabilities.osv_connector import (
    ensure_curated_advisories_seeded,
    sync_osv_for_components,
)
from app.modules.vulnerabilities.schemas import (
    ComponentVulnerabilityOut,
    ConnectorHealthOut,
    EnrichmentResultOut,
    VulnerabilityPage,
)
from app.modules.vulnerabilities.versioning import match_version_against_affected


SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "UNKNOWN": 4}


def _canonical_vuln_group_key(vuln: Vulnerability) -> str:
    """Group key for deduplicating advisories that refer to the same CVE/GHSA."""
    all_ids = {vuln.advisory_id.upper(), *(a.upper() for a in (vuln.aliases_json or []))}
    cves = sorted(i for i in all_ids if i.startswith("CVE-"))
    if cves:
        return cves[0]
    ghsas = sorted(i for i in all_ids if i.startswith("GHSA-"))
    if ghsas:
        return ghsas[0]
    return vuln.advisory_id.upper()


def enrich_scan_vulnerabilities(
    db: Session,
    *,
    scan: Scan,
    actor_id: str | None = None,
    force_refresh: bool = False,
    http_client: httpx.Client | None = None,
) -> EnrichmentResultOut:
    """
    Correlate resolved scan components against OSV + curated advisories and deduplicate matches.
    """
    ensure_curated_advisories_seeded(db)

    rows = db.execute(
        select(ScanComponent, Component)
        .join(Component, Component.id == ScanComponent.component_id)
        .where(ScanComponent.scan_id == scan.id)
    ).all()

    resolved_components: dict[str, tuple[ScanComponent, Component]] = {}
    unresolved_count = 0
    for sc, comp in rows:
        if sc.resolution_status != "resolved" or comp.version == "unresolved":
            unresolved_count += 1
            continue
        existing = resolved_components.get(comp.id)
        if not existing:
            resolved_components[comp.id] = (sc, comp)

    pkg_tuples = [
        (comp.ecosystem, comp.package_name, comp.version)
        for _sc, comp in resolved_components.values()
    ]
    connector_warnings = sync_osv_for_components(
        db,
        packages=pkg_tuples,
        force_refresh=force_refresh,
        http_client=http_client,
    )
    kev_catalog = sync_kev_catalog(
        db, force_refresh=force_refresh, http_client=http_client
    )

    # Clear prior matches for this scan so re-enrichment reflects latest advisories cleanly
    db.execute(
        delete(ComponentVulnerability).where(ComponentVulnerability.scan_id == scan.id)
    )
    db.flush()

    all_vulns = db.scalars(select(Vulnerability)).all()
    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}
    matched_count = 0

    for comp_id, (sc, comp) in resolved_components.items():
        # Collect matches per canonical CVE/GHSA group so live 'osv' wins over 'curated_local'
        best_by_group: dict[str, tuple[Vulnerability, str | None, str]] = {}

        for vuln in all_vulns:
            is_match, fixed_ver, confidence = match_version_against_affected(
                ecosystem=comp.ecosystem,
                package_name=comp.package_name,
                version=comp.version,
                affected_ranges=vuln.affected_ranges_json or [],
            )
            if not is_match:
                continue

            group_key = _canonical_vuln_group_key(vuln)
            current = best_by_group.get(group_key)
            # Prefer live 'osv' over 'curated_local'
            if current is None or (current[0].source != "osv" and vuln.source == "osv"):
                best_by_group[group_key] = (vuln, fixed_ver, confidence)

        for vuln, fixed_ver, confidence in best_by_group.values():
            kev_hit = match_kev_entry(
                kev_catalog,
                advisory_id=vuln.advisory_id,
                aliases=vuln.aliases_json or [],
            )
            db.add(
                ComponentVulnerability(
                    scan_id=scan.id,
                    component_id=comp_id,
                    vulnerability_id=vuln.id,
                    match_confidence=confidence,
                    source_attribution=vuln.source,
                    fixed_version=fixed_ver,
                    evidence_json={
                        "ecosystem": comp.ecosystem,
                        "package_name": comp.package_name,
                        "installed_version": comp.version,
                        "purl": comp.purl,
                        "advisory_id": vuln.advisory_id,
                        "aliases": vuln.aliases_json,
                        "fixed_version": fixed_ver,
                        "is_kev": bool(kev_hit),
                        "kev_entry": kev_hit,
                        "retrieved_at": vuln.retrieved_at.isoformat(),
                    },
                )
            )
            sev_key = vuln.severity if vuln.severity in severity_counts else "UNKNOWN"
            severity_counts[sev_key] += 1
            matched_count += 1

    # Flush matched ComponentVulnerability rows before syncing findings
    db.flush()
    from app.modules.risk.service import sync_findings_for_scan

    findings_sync = sync_findings_for_scan(db, scan=scan, actor_id=actor_id)
    scan.scope_json = {
        **scan.scope_json,
        "vulnerability_count": matched_count,
        "severity_counts": severity_counts,
        "unresolved_skipped_for_vuln": unresolved_count,
        "enrichment_warnings": connector_warnings,
        "findings_sync": findings_sync,
    }

    record_audit_event(
        db,
        actor_id=actor_id,
        project_id=scan.project_id,
        action="scan.enriched",
        target_type="scan",
        target_id=scan.id,
        outcome="success",
        metadata={
            "matched_count": matched_count,
            "severity_counts": severity_counts,
            "unresolved_skipped": unresolved_count,
        },
    )
    db.commit()

    return EnrichmentResultOut(
        scan_id=scan.id,
        matched_count=matched_count,
        unresolved_skipped=unresolved_count,
        severity_counts=severity_counts,
        warnings=connector_warnings,
    )


def trigger_scan_enrichment(
    db: Session,
    *,
    scan_id: str,
    user: User,
    force_refresh: bool = True,
) -> EnrichmentResultOut:
    """Authorized endpoint handler to refresh vulnerability matches for a scan."""
    scan = get_scan_authorized(db, scan_id=scan_id, user=user)
    require_project_access(
        db,
        project_id=scan.project_id,
        user=user,
        allowed_roles={"project_owner", "security_analyst"},
        action_name="scan.enrich",
    )
    return enrich_scan_vulnerabilities(
        db, scan=scan, actor_id=user.id, force_refresh=force_refresh
    )


def list_scan_vulnerabilities(
    db: Session,
    *,
    scan_id: str,
    user: User,
    severity: str | None = None,
    ecosystem: str | None = None,
    search: str | None = None,
    limit: int = 100,
    offset: int = 0,
) -> VulnerabilityPage:
    """List matched vulnerabilities for an authorized scan."""
    scan = get_scan_authorized(db, scan_id=scan_id, user=user)

    base = (
        select(ComponentVulnerability, Vulnerability, Component)
        .join(Vulnerability, Vulnerability.id == ComponentVulnerability.vulnerability_id)
        .join(Component, Component.id == ComponentVulnerability.component_id)
        .where(ComponentVulnerability.scan_id == scan.id)
    )
    count_stmt = (
        select(func.count(ComponentVulnerability.id))
        .join(Vulnerability, Vulnerability.id == ComponentVulnerability.vulnerability_id)
        .join(Component, Component.id == ComponentVulnerability.component_id)
        .where(ComponentVulnerability.scan_id == scan.id)
    )

    if severity:
        sev_clean = severity.strip().upper()
        base = base.where(Vulnerability.severity == sev_clean)
        count_stmt = count_stmt.where(Vulnerability.severity == sev_clean)
    if ecosystem:
        eco_clean = ecosystem.strip().lower()
        base = base.where(Component.ecosystem == eco_clean)
        count_stmt = count_stmt.where(Component.ecosystem == eco_clean)
    if search:
        pat = f"%{search.strip().lower()}%"
        cond = or_(
            func.lower(Component.package_name).like(pat),
            func.lower(Vulnerability.advisory_id).like(pat),
            func.lower(Vulnerability.summary).like(pat),
        )
        base = base.where(cond)
        count_stmt = count_stmt.where(cond)

    # Fetch scan_component direct/depth flags for context
    sc_rows = db.scalars(
        select(ScanComponent).where(ScanComponent.scan_id == scan.id)
    ).all()
    sc_context: dict[str, tuple[bool, int]] = {}
    for sc in sc_rows:
        prev = sc_context.get(sc.component_id)
        if not prev:
            sc_context[sc.component_id] = (sc.direct_flag, sc.depth)
        else:
            sc_context[sc.component_id] = (prev[0] or sc.direct_flag, min(prev[1], sc.depth))

    total = db.scalar(count_stmt) or 0
    rows = db.execute(base).all()

    # Sort by severity rank then CVSS score desc then package name
    rows.sort(
        key=lambda r: (
            SEVERITY_ORDER.get(r[1].severity, 99),
            -(r[1].cvss_score or 0.0),
            r[2].package_name,
        )
    )
    paged = rows[offset : offset + limit]

    items = []
    for cv, vuln, comp in paged:
        direct_flag, depth = sc_context.get(comp.id, (True, 1))
        items.append(
            ComponentVulnerabilityOut(
                id=cv.id,
                scan_id=cv.scan_id,
                component_id=comp.id,
                ecosystem=comp.ecosystem,
                package_name=comp.package_name,
                installed_version=comp.version,
                purl=comp.purl,
                direct_flag=direct_flag,
                depth=depth,
                advisory_id=vuln.advisory_id,
                aliases=vuln.aliases_json,
                source=vuln.source,
                source_attribution=cv.source_attribution,
                severity=vuln.severity,
                cvss_score=vuln.cvss_score,
                cvss_vector=vuln.cvss_vector,
                cwe_ids=vuln.cwe_ids_json,
                summary=vuln.summary,
                fixed_version=cv.fixed_version,
                match_confidence=cv.match_confidence,
                references=vuln.references_json,
                retrieved_at=vuln.retrieved_at,
                evidence=cv.evidence_json,
            )
        )

    summary = {
        "vulnerability_count": scan.scope_json.get("vulnerability_count", total),
        "severity_counts": scan.scope_json.get("severity_counts", {}),
        "unresolved_skipped": scan.scope_json.get("unresolved_skipped_for_vuln", 0),
        "warnings": scan.scope_json.get("enrichment_warnings", []),
    }
    return VulnerabilityPage(
        items=items,
        total=total,
        limit=limit,
        offset=offset,
        summary=summary,
    )


def get_connector_health(db: Session) -> list[ConnectorHealthOut]:
    """Return status and cache statistics for vulnerability intelligence connectors."""
    cached_count = db.scalar(select(func.count(AdvisoryCache.cache_key))) or 0
    vuln_count = db.scalar(select(func.count(Vulnerability.id))) or 0
    states = db.scalars(select(ConnectorState)).all()

    if not states:
        return [
            ConnectorHealthOut(
                connector_name="osv",
                status="ready",
                last_success_at=None,
                last_error_at=None,
                last_error=None,
                cached_packages=cached_count,
                stored_advisories=vuln_count,
            )
        ]

    return [
        ConnectorHealthOut(
            connector_name=s.connector_name,
            status=s.status,
            last_success_at=s.last_success_at,
            last_error_at=s.last_error_at,
            last_error=s.last_error,
            cached_packages=cached_count,
            stored_advisories=vuln_count,
        )
        for s in states
    ]
