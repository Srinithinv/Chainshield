"""CISA Known Exploited Vulnerabilities (KEV) intelligence connector with SQLite cache."""

from datetime import datetime, timedelta, timezone
import httpx
from sqlalchemy.orm import Session

from app.config import settings
from app.models import AdvisoryCache, ConnectorState, utc_now


CISA_KEV_FEED_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)

# Verified offline KEV baseline for deterministic offline operation and testing
CURATED_KEV_ENTRIES: dict[str, dict] = {
    "CVE-2023-44487": {
        "cve_id": "CVE-2023-44487",
        "vendor_project": "IETF / Multiple Vendors",
        "product": "HTTP/2 Protocol & Libraries (e.g., golang.org/x/net)",
        "vulnerability_name": "HTTP/2 Rapid Reset Attack Denial-of-Service Vulnerability",
        "date_added": "2023-10-10",
        "known_ransomware_campaign_use": "Unknown",
        "source": "curated_kev_baseline",
    },
    "CVE-2021-44228": {
        "cve_id": "CVE-2021-44228",
        "vendor_project": "Apache",
        "product": "Log4j2",
        "vulnerability_name": "Apache Log4j2 Remote Code Execution Vulnerability (Log4Shell)",
        "date_added": "2021-12-10",
        "known_ransomware_campaign_use": "Known",
        "source": "curated_kev_baseline",
    },
}


def _ensure_utc(dt: datetime) -> datetime:
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt


def _set_kev_connector_state(
    db: Session,
    *,
    status: str,
    error_message: str | None = None,
) -> None:
    now = utc_now()
    state = db.get(ConnectorState, "cisa_kev")
    if not state:
        state = ConnectorState(connector_name="cisa_kev")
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


def sync_kev_catalog(
    db: Session,
    *,
    force_refresh: bool = False,
    http_client: httpx.Client | None = None,
) -> dict[str, dict]:
    """Return active KEV catalog dictionary keyed by uppercase CVE ID."""
    catalog: dict[str, dict] = dict(CURATED_KEV_ENTRIES)
    now = utc_now()
    cache_key = "kev:catalog:v1"

    cached = db.get(AdvisoryCache, cache_key)
    if cached and not force_refresh and _ensure_utc(cached.expires_at) > now:
        for item in cached.advisory_ids_json or []:
            if isinstance(item, dict) and item.get("cve_id"):
                catalog[str(item["cve_id"]).upper()] = item
        return catalog

    if not settings.enable_live_osv:
        _set_kev_connector_state(
            db,
            status="offline",
            error_message="Live feeds disabled; using curated offline CISA KEV baseline.",
        )
        return catalog

    owns_client = http_client is None
    client = http_client or httpx.Client(timeout=settings.osv_timeout_seconds)
    try:
        resp = client.get(CISA_KEV_FEED_URL)
        resp.raise_for_status()
        payload = resp.json()
        vulns = payload.get("vulnerabilities") or []

        compact_entries: list[dict] = []
        for entry in vulns:
            if not isinstance(entry, dict):
                continue
            cve = str(entry.get("cveID") or "").strip().upper()
            if not cve:
                continue
            record = {
                "cve_id": cve,
                "vendor_project": str(entry.get("vendorProject") or ""),
                "product": str(entry.get("product") or ""),
                "vulnerability_name": str(entry.get("vulnerabilityName") or ""),
                "date_added": str(entry.get("dateAdded") or ""),
                "known_ransomware_campaign_use": str(
                    entry.get("knownRansomwareCampaignUse") or "Unknown"
                ),
                "source": "cisa_kev_live",
            }
            catalog[cve] = record
            compact_entries.append(record)

        ttl = timedelta(hours=max(12, settings.advisory_cache_ttl_hours))
        if not cached:
            db.add(
                AdvisoryCache(
                    cache_key=cache_key,
                    source="cisa_kev",
                    advisory_ids_json=compact_entries,
                    fetched_at=now,
                    expires_at=now + ttl,
                )
            )
        else:
            cached.advisory_ids_json = compact_entries
            cached.fetched_at = now
            cached.expires_at = now + ttl

        _set_kev_connector_state(db, status="healthy")
    except Exception as exc:  # noqa: BLE001
        _set_kev_connector_state(
            db,
            status="degraded",
            error_message=f"CISA KEV live fetch failed ({type(exc).__name__}); using curated offline KEV baseline.",
        )
        if cached:
            for item in cached.advisory_ids_json or []:
                if isinstance(item, dict) and item.get("cve_id"):
                    catalog[str(item["cve_id"]).upper()] = item
    finally:
        if owns_client:
            client.close()

    return catalog


def match_kev_entry(
    kev_catalog: dict[str, dict],
    *,
    advisory_id: str,
    aliases: list[str] | None = None,
) -> dict | None:
    """Check whether advisory_id or any alias CVE appears in CISA KEV."""
    candidates = [advisory_id, *(aliases or [])]
    for raw in candidates:
        key = str(raw).strip().upper()
        if key in kev_catalog:
            return kev_catalog[key]
    return None
