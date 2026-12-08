"""Tests for project isolation (IDOR), membership RBAC, audit logs, and Alembic migrations."""

from pathlib import Path
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import inspect

from app.db import build_engine


def _register(client: TestClient, email: str, name: str) -> dict:
    res = client.post(
        "/api/v1/auth/register",
        json={"email": email, "full_name": name, "password": "StrongPass!123"},
    )
    assert res.status_code == 201, res.text
    return res.json()


def test_project_isolation_and_membership_roles(client: TestClient) -> None:
    admin = _register(client, "admin@chainshield.local", "Admin")
    owner = _register(client, "owner@chainshield.local", "Owner")
    auditor = _register(client, "auditor@chainshield.local", "Auditor")
    outsider = _register(client, "outsider@chainshield.local", "Outsider")

    owner_headers = {"Authorization": f"Bearer {owner['access_token']}"}
    auditor_headers = {"Authorization": f"Bearer {auditor['access_token']}"}
    outsider_headers = {"Authorization": f"Bearer {outsider['access_token']}"}
    admin_headers = {"Authorization": f"Bearer {admin['access_token']}"}

    # Owner creates a project
    create_res = client.post(
        "/api/v1/projects",
        json={
            "name": "Payments Web App",
            "description": "Core payment API dependencies",
            "criticality": "high",
            "ecosystems": ["pip", "npm"],
            "repo_url": "https://github.com/example/payments-app",
            "authorized_scope_note": "Local lab testing only",
        },
        headers=owner_headers,
    )
    assert create_res.status_code == 201, create_res.text
    project = create_res.json()
    project_id = project["id"]
    assert project["my_role"] == "project_owner"

    # Outsider and even non-member platform_admin cannot list or read the project
    assert client.get("/api/v1/projects", headers=outsider_headers).json()["total"] == 0
    assert client.get(f"/api/v1/projects/{project_id}", headers=outsider_headers).status_code == 403
    assert client.get(f"/api/v1/projects/{project_id}", headers=admin_headers).status_code == 403

    # Owner adds auditor as read-only reviewer
    add_auditor = client.post(
        f"/api/v1/projects/{project_id}/members",
        json={"email": "auditor@chainshield.local", "role": "auditor"},
        headers=owner_headers,
    )
    assert add_auditor.status_code == 200
    assert add_auditor.json()["role"] == "auditor"

    # Auditor can view project, members, and audit trail, but cannot edit or manage members
    assert client.get(f"/api/v1/projects/{project_id}", headers=auditor_headers).status_code == 200
    assert (
        client.get(f"/api/v1/projects/{project_id}/members", headers=auditor_headers).status_code
        == 200
    )
    audit_res = client.get(
        f"/api/v1/projects/{project_id}/audit-events", headers=auditor_headers
    )
    assert audit_res.status_code == 200
    audit_actions = {item["action"] for item in audit_res.json()["items"]}
    assert "project.created" in audit_actions
    assert "project.read_denied" in audit_actions
    assert "project.member_added" in audit_actions

    assert (
        client.patch(
            f"/api/v1/projects/{project_id}",
            json={"criticality": "low"},
            headers=auditor_headers,
        ).status_code
        == 403
    )
    assert (
        client.post(
            f"/api/v1/projects/{project_id}/members",
            json={"email": "outsider@chainshield.local", "role": "auditor"},
            headers=auditor_headers,
        ).status_code
        == 403
    )

    # Cannot remove sole project owner
    rm_owner = client.delete(
        f"/api/v1/projects/{project_id}/members/{owner['user']['id']}",
        headers=owner_headers,
    )
    assert rm_owner.status_code == 400
    assert rm_owner.json()["error"]["code"] == "last_project_owner_protected"


def test_repo_url_rejects_ssrf_targets(client: TestClient) -> None:
    user = _register(client, "ssrf@chainshield.local", "SSRF Tester")
    headers = {"Authorization": f"Bearer {user['access_token']}"}

    for bad_url in [
        "http://github.com/example/repo",
        "https://localhost/repo",
        "https://127.0.0.1/repo",
        "https://169.254.169.254/latest/meta-data",
    ]:
        res = client.post(
            "/api/v1/projects",
            json={"name": "Bad URL", "repo_url": bad_url},
            headers=headers,
        )
        assert res.status_code == 422, f"Expected 422 for {bad_url}"


def test_alembic_upgrade_head_creates_all_phase1_tables(tmp_path: Path) -> None:
    backend_dir = Path(__file__).resolve().parent.parent
    db_file = tmp_path / "migrated.db"
    db_url = f"sqlite:///{db_file.as_posix()}"

    cfg = Config(str(backend_dir / "alembic.ini"))
    cfg.set_main_option("script_location", str(backend_dir / "alembic"))
    cfg.set_main_option("sqlalchemy.url", db_url)

    command.upgrade(cfg, "head")

    engine = build_engine(db_url)
    tables = set(inspect(engine).get_table_names())
    engine.dispose()

    expected = {
        "users",
        "refresh_tokens",
        "organizations",
        "projects",
        "project_members",
        "audit_events",
        "scans",
        "scan_artifacts",
        "components",
        "scan_components",
        "dependency_edges",
        "vulnerabilities",
        "component_vulnerabilities",
        "advisory_cache",
        "connector_states",
        "risk_policies",
        "findings",
        "finding_comments",
        "remediation_tasks",
        "model_assessments",
        "validation_jobs",
        "attestations",
        "signature_records",
        "quantum_experiments",
        "notifications",
        "alembic_version",
    }
    assert expected.issubset(tables)
