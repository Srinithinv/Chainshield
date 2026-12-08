"""Tests for pip/npm/SBOM parsers, cycle handling, scan API, idempotency, and RBAC."""

import json
from fastapi.testclient import TestClient

from app.modules.dependencies.parsers.npm_parser import parse_package_lock_json
from app.modules.dependencies.parsers.pip_parser import (
    parse_pyproject_toml,
    parse_requirements_txt,
)
from app.modules.dependencies.parsers.sbom_parser import (
    parse_cyclonedx_json,
    parse_spdx_json,
)


def _register(client: TestClient, email: str, name: str) -> dict:
    res = client.post(
        "/api/v1/auth/register",
        json={"email": email, "full_name": name, "password": "StrongPass!123"},
    )
    assert res.status_code == 201, res.text
    return res.json()


def test_pip_parsers_normalize_and_mark_unpinned_as_unresolved() -> None:
    req_bytes = b"""
    # App deps
    Flask==3.0.3
    requests_oauthlib>=1.3.1
    Django[argon2]==5.1.2 ; python_version >= "3.11"
    """
    parsed = parse_requirements_txt(req_bytes, "requirements.txt")
    by_name = {c.package_name: c for c in parsed.components}

    assert by_name["flask"].purl == "pkg:pypi/flask@3.0.3"
    assert by_name["flask"].resolution_status == "resolved"
    assert by_name["django"].version == "5.1.2"
    assert by_name["requests-oauthlib"].resolution_status == "unresolved"
    assert by_name["requests-oauthlib"].version == "unresolved"
    assert len(parsed.warnings) == 1

    toml_bytes = b"""
    [project]
    name = "demo"
    dependencies = ["fastapi==0.115.6", "httpx>=0.27"]
    """
    toml_res = parse_pyproject_toml(toml_bytes, "pyproject.toml")
    toml_names = {c.package_name: c for c in toml_res.components}
    assert toml_names["fastapi"].resolution_status == "resolved"
    assert toml_names["httpx"].resolution_status == "unresolved"


def test_npm_lock_parser_resolves_transitive_and_survives_cycles() -> None:
    lock_doc = {
        "name": "demo-web",
        "lockfileVersion": 3,
        "packages": {
            "": {"dependencies": {"express": "^4.19.2"}},
            "node_modules/express": {
                "version": "4.19.2",
                "license": "MIT",
                "dependencies": {"cycle-a": "1.0.0"},
            },
            "node_modules/cycle-a": {
                "version": "1.0.0",
                "dependencies": {"cycle-b": "1.0.0"},
            },
            "node_modules/cycle-b": {
                "version": "1.0.0",
                "dependencies": {"cycle-a": "1.0.0"},
            },
        },
    }
    parsed = parse_package_lock_json(json.dumps(lock_doc).encode("utf-8"), "package-lock.json")
    by_name = {c.package_name: c for c in parsed.components}

    assert by_name["express"].direct_flag is True
    assert by_name["express"].depth == 1
    assert by_name["cycle-a"].direct_flag is False
    assert by_name["cycle-a"].depth == 2
    assert by_name["cycle-b"].depth == 3
    assert len(parsed.edges) == 4


def test_cyclonedx_and_spdx_parsers_extract_graph_and_purls() -> None:
    cdx = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "metadata": {"component": {"bom-ref": "app-root", "name": "app"}},
        "components": [
            {
                "bom-ref": "ref-axios",
                "name": "axios",
                "version": "1.7.2",
                "purl": "pkg:npm/axios@1.7.2",
                "licenses": [{"license": {"id": "MIT"}}],
            },
            {
                "bom-ref": "ref-follow",
                "name": "follow-redirects",
                "version": "1.15.6",
                "purl": "pkg:npm/follow-redirects@1.15.6",
            },
        ],
        "dependencies": [
            {"ref": "app-root", "dependsOn": ["ref-axios"]},
            {"ref": "ref-axios", "dependsOn": ["ref-follow"]},
        ],
    }
    cdx_res = parse_cyclonedx_json(json.dumps(cdx).encode("utf-8"), "bom.cdx.json")
    cdx_by_name = {c.package_name: c for c in cdx_res.components}
    assert cdx_by_name["axios"].direct_flag is True
    assert cdx_by_name["axios"].license_id == "MIT"
    assert cdx_by_name["follow-redirects"].direct_flag is False
    assert cdx_by_name["follow-redirects"].depth == 2

    spdx = {
        "spdxVersion": "SPDX-2.3",
        "documentDescribes": ["SPDXRef-Root"],
        "packages": [
            {"SPDXID": "SPDXRef-Root", "name": "demo-app"},
            {
                "SPDXID": "SPDXRef-Flask",
                "name": "Flask",
                "versionInfo": "3.0.3",
                "licenseConcluded": "BSD-3-Clause",
                "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:pypi/flask@3.0.3"}],
            },
            {
                "SPDXID": "SPDXRef-Werkzeug",
                "name": "Werkzeug",
                "versionInfo": "3.0.3",
                "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:pypi/werkzeug@3.0.3"}],
            },
        ],
        "relationships": [
            {"spdxElementId": "SPDXRef-Root", "relationshipType": "DEPENDS_ON", "relatedSpdxElement": "SPDXRef-Flask"},
            {"spdxElementId": "SPDXRef-Flask", "relationshipType": "DEPENDS_ON", "relatedSpdxElement": "SPDXRef-Werkzeug"},
        ],
    }
    spdx_res = parse_spdx_json(json.dumps(spdx).encode("utf-8"), "app.spdx.json")
    spdx_by_name = {c.package_name: c for c in spdx_res.components}
    assert spdx_by_name["flask"].direct_flag is True
    assert spdx_by_name["werkzeug"].depth == 2


def test_scan_api_end_to_end_idempotency_and_rbac(client: TestClient) -> None:
    owner = _register(client, "owner@chainshield.local", "Owner")
    auditor = _register(client, "auditor@chainshield.local", "Auditor")
    outsider = _register(client, "outsider@chainshield.local", "Outsider")

    owner_headers = {"Authorization": f"Bearer {owner['access_token']}"}
    auditor_headers = {"Authorization": f"Bearer {auditor['access_token']}"}
    outsider_headers = {"Authorization": f"Bearer {outsider['access_token']}"}

    proj = client.post(
        "/api/v1/projects",
        json={"name": "Fixture Scan Project", "ecosystems": ["pip", "npm"]},
        headers=owner_headers,
    ).json()
    project_id = proj["id"]

    client.post(
        f"/api/v1/projects/{project_id}/members",
        json={"email": "auditor@chainshield.local", "role": "auditor"},
        headers=owner_headers,
    )

    # Auditor cannot create scans
    auditor_upload = client.post(
        f"/api/v1/projects/{project_id}/scans",
        files={"file": ("requirements.txt", b"flask==3.0.3\n", "text/plain")},
        headers=auditor_headers,
    )
    assert auditor_upload.status_code == 403

    # Owner submits scan with idempotency key
    lock_payload = json.dumps(
        {
            "name": "fixture-npm",
            "lockfileVersion": 3,
            "packages": {
                "": {"dependencies": {"@scope/ui": "1.0.0"}},
                "node_modules/@scope/ui": {
                    "version": "1.0.0",
                    "dependencies": {"ms": "2.1.3"},
                },
                "node_modules/ms": {"version": "2.1.3"},
            },
        }
    ).encode("utf-8")

    scan_res = client.post(
        f"/api/v1/projects/{project_id}/scans",
        files={"file": ("package-lock.json", lock_payload, "application/json")},
        headers={**owner_headers, "Idempotency-Key": "scan-run-001"},
    )
    assert scan_res.status_code == 201, scan_res.text
    scan_id = scan_res.json()["id"]

    # Repeated idempotency key returns the same scan
    dup_res = client.post(
        f"/api/v1/projects/{project_id}/scans",
        files={"file": ("package-lock.json", lock_payload, "application/json")},
        headers={**owner_headers, "Idempotency-Key": "scan-run-001"},
    )
    assert dup_res.status_code == 201
    assert dup_res.json()["id"] == scan_id

    # BackgroundTasks completed in TestClient
    detail = client.get(f"/api/v1/scans/{scan_id}", headers=auditor_headers)
    assert detail.status_code == 200
    assert detail.json()["status"] == "completed"
    assert detail.json()["scope"]["component_count"] == 2

    # Components filtering & graph
    comps = client.get(
        f"/api/v1/scans/{scan_id}/components?direct_only=true",
        headers=auditor_headers,
    )
    assert comps.status_code == 200
    assert comps.json()["total"] == 1
    assert comps.json()["items"][0]["purl"] == "pkg:npm/%40scope/ui@1.0.0"

    graph = client.get(f"/api/v1/scans/{scan_id}/graph", headers=auditor_headers)
    assert graph.status_code == 200
    assert len(graph.json()["nodes"]) == 2
    assert len(graph.json()["edges"]) == 2

    # Outsider cannot read scan or components
    assert client.get(f"/api/v1/scans/{scan_id}", headers=outsider_headers).status_code == 403
    assert client.get(f"/api/v1/scans/{scan_id}/components", headers=outsider_headers).status_code == 403
