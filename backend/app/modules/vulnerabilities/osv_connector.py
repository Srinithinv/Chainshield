"""OSV vulnerability connector with local SQLite caching and graceful fallback."""

from datetime import datetime, timedelta, timezone
import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import settings
from app.models import AdvisoryCache, ConnectorState, Vulnerability, utc_now
from app.modules.vulnerabilities.curated_advisories import CURATED_ADVISORIES
from app.modules.vulnerabilities.versioning import severity_from_cvss_score


def _osv_ecosystem_name(ecosystem: str) -> str | None:
    eco = ecosystem.lower()
    if eco in {"pip", "pypi"}:
        return "PyPI"
    if eco == "npm":
        return "npm"
    if eco in {"go", "golang"}:
        return "Go"
    if eco in {"cargo", "crates.io"}:
        return "crates.io"
    return None


def _parse_iso_dt(raw: str | None) -> datetime | None:
    if not raw:
        return None
    try:
        return datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None


def _extract_osv_severity(vuln_json: dict) -> tuple[str, float | None, str | None]:
    """Extract normalized (severity, cvss_score, cvss_vector) from OSV payload."""
    cvss_score: float | None = None
    cvss_vector: str | None = None

    for sev_entry in vuln_json.get("severity") or []:
        if not isinstance(sev_entry, dict):
            continue
        score_raw = str(sev_entry.get("score") or "")
        if score_raw.startswith("CVSS:"):
            cvss_vector = score_raw[:120]
        else:
            try:
                cvss_score = float(score_raw)
            except ValueError:
                pass

    db_spec = vuln_json.get("database_specific") or {}
    db_sev = str(db_spec.get("severity") or "").upper()
    if db_sev in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}:
        return db_sev, cvss_score, cvss_vector

    if cvss_score is not None:
        return severity_from_cvss_score(cvss_score), cvss_score, cvss_vector

    return "MEDIUM" if vuln_json.get("affected") else "UNKNOWN", None, cvss_vector


def _normalize_osv_affected(vuln_json: dict) -> list[dict]:
    """Normalize OSV affected entries into internal affected_ranges_json format."""
    normalized: list[dict] = []
    for aff in vuln_json.get("affected") or []:
        if not isinstance(aff, dict):
            continue
        pkg = aff.get("package") or {}
        raw_eco = str(pkg.get("ecosystem") or "").lower()
        if raw_eco == "pypi":
            eco = "pip"
        elif raw_eco == "crates.io":
            eco = "cargo"
        else:
            eco = raw_eco
        pkg_name = str(pkg.get("name") or "").strip().lower()
        if not pkg_name:
            continue
        normalized.append(
            {
                "ecosystem": eco,
                "package_name": pkg_name,
                "ranges": aff.get("ranges") or [],
                "versions": aff.get("versions") or [],
            }
        )
    return normalized


def ensure_curated_advisories_seeded(db: Session) -> None:
    """Upsert curated local fallback advisories into the vulnerabilities table."""
    now = utc_now()
    for item in CURATED_ADVISORIES:
        existing = db.scalar(
            select(Vulnerability).where(
                Vulnerability.source == item["source"],
                Vulnerability.advisory_id == item["advisory_id"],
            )
        )
        if existing:
            continue
        db.add(
            Vulnerability(
                source=item["source"],
                advisory_id=item["advisory_id"],
                aliases_json=item["aliases"],
                summary=item["summary"],
                severity=item["severity"],
                cvss_score=item["cvss_score"],
                cvss_vector=item["cvss_vector"],
                cwe_ids_json=item["cwe_ids"],
                affected_ranges_json=item["affected_ranges"],
                references_json=item["references"],
                retrieved_at=now,
                updated_at=now,
            )
        )
    db.flush()


def _upsert_osv_vuln(db: Session, vuln_json: dict) -> Vulnerability:
    advisory_id = str(vuln_json.get("id") or "")
    now = utc_now()
    sev, cvss_score, cvss_vector = _extract_osv_severity(vuln_json)
    db_spec = vuln_json.get("database_specific") or {}
    cwe_ids = [str(c) for c in (db_spec.get("cwe_ids") or [])]
    refs = [
        str(r.get("url"))
        for r in (vuln_json.get("references") or [])
        if isinstance(r, dict) and r.get("url")
    ][:10]
    summary = str(vuln_json.get("summary") or vuln_json.get("details") or advisory_id)[:1000]
    aliases = [str(a) for a in (vuln_json.get("aliases") or [])]
    affected_ranges = _normalize_osv_affected(vuln_json)

    existing = db.scalar(
        select(Vulnerability).where(
            Vulnerability.source == "osv",
            Vulnerability.advisory_id == advisory_id,
        )
    )
    if existing:
        existing.aliases_json = aliases
        existing.summary = summary
        existing.severity = sev
        existing.cvss_score = cvss_score
        existing.cvss_vector = cvss_vector
        existing.cwe_ids_json = cwe_ids
        existing.affected_ranges_json = affected_ranges
        existing.references_json = refs
        existing.published_at = _parse_iso_dt(vuln_json.get("published"))
        existing.modified_at = _parse_iso_dt(vuln_json.get("modified"))
        existing.retrieved_at = now
        existing.updated_at = now
        return existing

    vuln = Vulnerability(
        source="osv",
        advisory_id=advisory_id,
        aliases_json=aliases,
        summary=summary,
        severity=sev,
        cvss_score=cvss_score,
        cvss_vector=cvss_vector,
        cwe_ids_json=cwe_ids,
        affected_ranges_json=affected_ranges,
        references_json=refs,
        published_at=_parse_iso_dt(vuln_json.get("published")),
        modified_at=_parse_iso_dt(vuln_json.get("modified")),
        retrieved_at=now,
        updated_at=now,
    )
    db.add(vuln)
    db.flush()
    return vuln


def _update_connector_state(
    db: Session,
    *,
    connector_name: str,
    status: str,
    error_message: str | None = None,
) -> None:
    now = utc_now()
    state = db.get(ConnectorState, connector_name)
    if not state:
        state = ConnectorState(connector_name=connector_name)
        db.add(state)
    state.status = status
    state.updated_at = now
    if status == "healthy":
        state.last_success_at = now
        state.last_error = None
    else:
        state.last_error_at = now
        state.last_error = (error_message or "")[:500]
    db.flush()


def _ensure_utc(dt: datetime) -> datetime:
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt


def sync_osv_for_components(
    db: Session,
    *,
    packages: list[tuple[str, str, str]],
    force_refresh: bool = False,
    http_client: httpx.Client | None = None,
) -> list[str]:
    """
    Query OSV batch API for uncached (ecosystem, package_name, version) tuples.

    Returns a list of informational warnings if OSV is disabled or unreachable.
    """
    warnings: list[str] = []
    if not packages:
        return warnings

    if not settings.enable_live_osv:
        _update_connector_state(
            db,
            connector_name="osv",
            status="offline",
            error_message="Live OSV queries disabled by configuration; using cached/curated feed.",
        )
        return ["Live OSV feed disabled; matched against local cache and curated baseline."]

    now = utc_now()
    uncached: list[tuple[str, str, str, str]] = []  # (cache_key, osv_eco, pkg, ver)
    for eco, pkg, ver in packages:
        osv_eco = _osv_ecosystem_name(eco)
        if not osv_eco or not ver or ver == "unresolved":
            continue
        cache_key = f"osv:{eco}:{pkg}@{ver}"
        cached = db.get(AdvisoryCache, cache_key)
        if cached and not force_refresh and _ensure_utc(cached.expires_at) > now:
            continue
        uncached.append((cache_key, osv_eco, pkg, ver))

    if not uncached:
        return warnings

    # Query OSV in batches of 100
    batch_payload = {
        "queries": [
            {"package": {"ecosystem": osv_eco, "name": pkg}, "version": ver}
            for _, osv_eco, pkg, ver in uncached[:100]
        ]
    }

    owns_client = http_client is None
    client = http_client or httpx.Client(timeout=settings.osv_timeout_seconds)
    try:
        resp = client.post(
            f"{settings.osv_api_base_url.rstrip('/')}/querybatch",
            json=batch_payload,
        )
        resp.raise_for_status()
        results = resp.json().get("results") or []

        needed_vuln_ids: set[str] = set()
        ttl = timedelta(hours=settings.advisory_cache_ttl_hours)

        for idx, (cache_key, _osv_eco, _pkg, _ver) in enumerate(uncached[:100]):
            entry_res = results[idx] if idx < len(results) else {}
            vuln_refs = entry_res.get("vulns") or []
            adv_ids = [str(v["id"]) for v in vuln_refs if isinstance(v, dict) and v.get("id")]
            needed_vuln_ids.update(adv_ids)

            cache_row = db.get(AdvisoryCache, cache_key)
            if not cache_row:
                cache_row = AdvisoryCache(
                    cache_key=cache_key,
                    source="osv",
                    advisory_ids_json=adv_ids,
                    fetched_at=now,
                    expires_at=now + ttl,
                )
                db.add(cache_row)
            else:
                cache_row.advisory_ids_json = adv_ids
                cache_row.fetched_at = now
                cache_row.expires_at = now + ttl

        # Fetch full OSV advisory JSON for any newly seen advisory IDs (capped at 25 per run)
        fetched_count = 0
        for adv_id in sorted(needed_vuln_ids):
            existing = db.scalar(
                select(Vulnerability).where(
                    Vulnerability.source == "osv",
                    Vulnerability.advisory_id == adv_id,
                )
            )
            if existing and not force_refresh:
                continue
            if fetched_count >= 25:
                warnings.append(
                    "OSV advisory detail fetch cap (25) reached for this run; remaining cached on next refresh."
                )
                break
            v_resp = client.get(
                f"{settings.osv_api_base_url.rstrip('/')}/vulns/{adv_id}"
            )
            if v_resp.status_code == 200:
                _upsert_osv_vuln(db, v_resp.json())
                fetched_count += 1

        _update_connector_state(db, connector_name="osv", status="healthy")
    except Exception as exc:  # noqa: BLE001
        _update_connector_state(
            db,
            connector_name="osv",
            status="degraded",
            error_message=str(exc),
        )
        warnings.append(
            f"OSV live query failed ({type(exc).__name__}); matched against local cache and curated baseline."
        )
    finally:
        if owns_client:
            client.close()

    return warnings
