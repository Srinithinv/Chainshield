"""Tests for explainable risk scoring, triage controls, closure gates, and re-scan verification."""

from datetime import datetime, timedelta, timezone
from fastapi.testclient import TestClient

from app.modules.risk.scoring import compute_contextual_risk


def _register(client: TestClient, email: str, name: str) -> dict:
    res = client.post(
        "/api/v1/auth/register",
        json={"email": email, "full_name": name, "password": "StrongPass!123"},
    )
    assert res.status_code == 201, res.text
    return res.json()


def test_contextual_risk_scoring_orders_direct_critical_above_transitive_low() -> None:
    direct_crit = compute_contextual_risk(
        severity="HIGH",
        cvss_score=8.1,
        cwe_ids=["CWE-918"],
        summary="Server-Side Request Forgery (SSRF) in direct client",
        direct_flag=True,
        depth=1,
        is_dev=False,
        project_criticality="critical",
        match_confidence="high",
        fixed_version="2.0.0",
    )
    transitive_low = compute_contextual_risk(
        severity="MEDIUM",
        cvss_score=5.0,
        cwe_ids=[],
        summary="Minor issue",
        direct_flag=False,
        depth=4,
        is_dev=True,
        project_criticality="low",
        match_confidence="medium",
        fixed_version=None,
    )

    assert 0.0 <= transitive_low.risk_score < direct_crit.risk_score <= 100.0
    assert direct_crit.priority == "P1"
    assert len(direct_crit.explanation["factors"]) == 6
    assert "not a calibrated exploit probability" in direct_crit.explanation["disclaimer"]


def test_triage_closure_gate_rationale_and_rescan_verification_lifecycle(
    client: TestClient,
) -> None:
    admin = _register(client, "admin@chainshield.local", "Admin")
    owner = _register(client, "owner@chainshield.local", "Owner")
    auditor = _register(client, "auditor@chainshield.local", "Auditor")

    admin_headers = {"Authorization": f"Bearer {admin['access_token']}"}
    owner_headers = {"Authorization": f"Bearer {owner['access_token']}"}
    auditor_headers = {"Authorization": f"Bearer {auditor['access_token']}"}

    proj = client.post(
        "/api/v1/projects",
        json={"name": "Remediation Demo", "criticality": "high", "ecosystems": ["pip"]},
        headers=owner_headers,
    ).json()
    project_id = proj["id"]

    client.post(
        f"/api/v1/projects/{project_id}/members",
        json={"email": "auditor@chainshield.local", "role": "auditor"},
        headers=owner_headers,
    )

    # Scan 1: vulnerable Flask & requests
    scan1 = client.post(
        f"/api/v1/projects/{project_id}/scans",
        files={"file": ("requirements.txt", b"Flask==2.2.2\nrequests==2.28.1\n", "text/plain")},
        headers=owner_headers,
    )
    assert scan1.status_code == 201
    scan1_id = scan1.json()["id"]

    findings_page = client.get(
        f"/api/v1/projects/{project_id}/findings", headers=auditor_headers
    )
    assert findings_page.status_code == 200
    findings = findings_page.json()["items"]
    assert len(findings) == 2
    flask_finding = next(f for f in findings if f["package_name"] == "flask")
    requests_finding = next(f for f in findings if f["package_name"] == "requests")

    # Cannot mark fixed without re-scan evidence (M9)
    bad_close = client.patch(
        f"/api/v1/findings/{flask_finding['id']}",
        json={"status": "fixed"},
        headers=owner_headers,
    )
    assert bad_close.status_code == 400
    assert bad_close.json()["error"]["code"] == "closure_evidence_required"

    # False positive requires rationale; accepted_risk requires rationale + future expiry
    bad_fp = client.patch(
        f"/api/v1/findings/{requests_finding['id']}",
        json={"status": "false_positive", "triage_rationale": "no"},
        headers=owner_headers,
    )
    assert bad_fp.status_code == 400

    future_exp = (datetime.now(timezone.utc) + timedelta(days=30)).isoformat()
    bad_accept = client.patch(
        f"/api/v1/findings/{requests_finding['id']}",
        json={"status": "accepted_risk", "triage_rationale": "Mitigated at WAF"},
        headers=owner_headers,
    )
    assert bad_accept.status_code == 400

    # Auditor cannot triage or create remediation tasks
    assert (
        client.patch(
            f"/api/v1/findings/{flask_finding['id']}",
            json={"status": "in_progress"},
            headers=auditor_headers,
        ).status_code
        == 403
    )

    # Create remediation task and add comment for Flask finding
    task_res = client.post(
        f"/api/v1/findings/{flask_finding['id']}/remediation",
        json={"assignee_id": owner["user"]["id"], "title": "Upgrade Flask to >=2.3.2"},
        headers=owner_headers,
    )
    assert task_res.status_code == 201
    task_id = task_res.json()["id"]

    # Cannot mark remediation task verified_closed before re-scan
    bad_task_close = client.patch(
        f"/api/v1/remediation/{task_id}",
        json={"status": "verified_closed"},
        headers=owner_headers,
    )
    assert bad_task_close.status_code == 400

    # Mark task completed -> moves finding to resolved_pending_verify
    done_task = client.patch(
        f"/api/v1/remediation/{task_id}",
        json={"status": "completed", "resolution": "Bumped Flask in requirements.txt"},
        headers=owner_headers,
    )
    assert done_task.status_code == 200

    comment_res = client.post(
        f"/api/v1/findings/{flask_finding['id']}/comments",
        json={"body": "Upgraded in local branch; awaiting verification scan."},
        headers=owner_headers,
    )
    assert comment_res.status_code == 201

    detail = client.get(
        f"/api/v1/findings/{flask_finding['id']}", headers=auditor_headers
    )
    assert detail.status_code == 200
    assert detail.json()["status"] == "resolved_pending_verify"
    assert len(detail.json()["comments"]) == 1
    assert len(detail.json()["remediation_tasks"]) == 1

    # Test accepted_risk with future expiry on a temporary test, then re-scan
    # Keep requests open so re-scan verifies BOTH open and resolved_pending_verify transition to fixed!
    assert (
        client.patch(
            f"/api/v1/findings/{requests_finding['id']}",
            json={
                "status": "accepted_risk",
                "triage_rationale": "Temporary exception while testing",
                "accepted_risk_expires_at": future_exp,
            },
            headers=owner_headers,
        ).status_code
        == 200
    )
    # Reopen requests finding to open so Scan 2 verifies it fixed too
    assert (
        client.patch(
            f"/api/v1/findings/{requests_finding['id']}",
            json={"status": "open"},
            headers=owner_headers,
        ).status_code
        == 200
    )

    # Scan 2: upgraded safe versions!
    scan2 = client.post(
        f"/api/v1/projects/{project_id}/scans",
        files={"file": ("requirements.txt", b"Flask==3.0.3\nrequests==2.32.3\n", "text/plain")},
        headers=owner_headers,
    )
    assert scan2.status_code == 201
    scan2_id = scan2.json()["id"]

    # Both findings should now be verified fixed with fixed_in_scan_id == scan2_id
    after_findings = client.get(
        f"/api/v1/projects/{project_id}/findings", headers=auditor_headers
    ).json()["items"]
    assert all(f["status"] == "fixed" for f in after_findings)
    assert all(f["fixed_in_scan_id"] == scan2_id for f in after_findings)

    # Remediation task should automatically be verified_closed
    tasks_after = client.get(
        f"/api/v1/projects/{project_id}/remediation", headers=auditor_headers
    ).json()
    assert tasks_after[0]["status"] == "verified_closed"
    assert tasks_after[0]["closed_scan_id"] == scan2_id

    # Scan diff shows 2 upgraded components and 2 fixed findings
    diff = client.get(
        f"/api/v1/projects/{project_id}/scan-diff?base_scan_id={scan1_id}&target_scan_id={scan2_id}",
        headers=auditor_headers,
    )
    assert diff.status_code == 200
    assert len(diff.json()["upgraded_components"]) == 2
    assert len(diff.json()["fixed_findings"]) == 2

    # Regression Scan 3: Flask downgraded back to 2.2.2 -> finding reopens!
    scan3 = client.post(
        f"/api/v1/projects/{project_id}/scans",
        files={"file": ("requirements.txt", b"Flask==2.2.2\nrequests==2.32.3\n", "text/plain")},
        headers=owner_headers,
    )
    assert scan3.status_code == 201
    recheck = client.get(
        f"/api/v1/findings/{flask_finding['id']}", headers=owner_headers
    ).json()
    assert recheck["status"] == "open"
    assert recheck["fixed_in_scan_id"] is None

    # Risk policy admin endpoint RBAC check
    assert (
        client.put(
            "/api/v1/admin/risk-policy",
            json={
                "severity": 40,
                "exploit_evidence": 20,
                "exposure": 15,
                "reachability": 10,
                "criticality": 10,
                "confidence": 5,
            },
            headers=owner_headers,
        ).status_code
        == 403
    )
    assert (
        client.put(
            "/api/v1/admin/risk-policy",
            json={
                "severity": 40,
                "exploit_evidence": 20,
                "exposure": 15,
                "reachability": 10,
                "criticality": 10,
                "confidence": 5,
            },
            headers=admin_headers,
        ).status_code
        == 200
    )
