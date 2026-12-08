"""Tests for Phase 5 (ML), Phase 6 (Safe Validation), Phase 7 (Attestation/PQC/Quantum), and Phase 8 (Reports/Notifications)."""

import json
from fastapi.testclient import TestClient

from app.modules.attestation.pqc import run_pqc_self_test


def _register(client: TestClient, email: str, name: str) -> dict:
    res = client.post(
        "/api/v1/auth/register",
        json={"email": email, "full_name": name, "password": "StrongPass!123"},
    )
    assert res.status_code == 201, res.text
    return res.json()


def test_ml_anomaly_evaluation_assessment_and_human_review(client: TestClient) -> None:
    owner = _register(client, "owner@chainshield.local", "Owner")
    auditor = _register(client, "auditor@chainshield.local", "Auditor")
    owner_headers = {"Authorization": f"Bearer {owner['access_token']}"}
    auditor_headers = {"Authorization": f"Bearer {auditor['access_token']}"}

    # Evaluation metrics available
    eval_res = client.get("/api/v1/ml/evaluation", headers=owner_headers)
    assert eval_res.status_code == 200
    eval_data = eval_res.json()
    assert eval_data["dataset"]["total_samples"] == 240
    assert set(eval_data["models"].keys()) == {
        "rule_baseline",
        "logistic_regression",
        "random_forest",
        "isolation_forest",
    }
    assert eval_data["models"]["logistic_regression"]["pr_auc"] >= 0.8

    proj = client.post(
        "/api/v1/projects",
        json={"name": "ML Anomaly Project", "ecosystems": ["npm"]},
        headers=owner_headers,
    ).json()
    project_id = proj["id"]
    client.post(
        f"/api/v1/projects/{project_id}/members",
        json={"email": "auditor@chainshield.local", "role": "auditor"},
        headers=owner_headers,
    )

    suspicious_lock = json.dumps(
        {
            "name": "suspicious-demo",
            "lockfileVersion": 3,
            "packages": {
                "": {"dependencies": {"axios": "1.7.4", "axois": "99.0.1"}},
                "node_modules/axios": {"version": "1.7.4", "license": "MIT"},
                "node_modules/axois": {"version": "99.0.1", "hasInstallScript": True},
            },
        }
    ).encode("utf-8")
    scan = client.post(
        f"/api/v1/projects/{project_id}/scans",
        files={"file": ("package-lock.json", suspicious_lock, "application/json")},
        headers=owner_headers,
    )
    assert scan.status_code == 201
    scan_id = scan.json()["id"]

    # Auditor cannot trigger anomaly assess
    assert (
        client.post(
            f"/api/v1/scans/{scan_id}/anomaly-assess", headers=auditor_headers
        ).status_code
        == 403
    )

    assess = client.post(
        f"/api/v1/scans/{scan_id}/anomaly-assess", headers=owner_headers
    )
    assert assess.status_code == 200
    items = assess.json()
    assert len(items) == 2
    by_name = {i["package_name"]: i for i in items}
    assert by_name["axois"]["score"] > by_name["axios"]["score"]
    assert "name_typosquat_similarity" in by_name["axois"]["available_features"]

    # Human review decision
    rev = client.patch(
        f"/api/v1/anomalies/{by_name['axois']['id']}/review",
        json={"review_status": "confirmed_suspicious", "review_note": "Typosquat + 99.0.1"},
        headers=owner_headers,
    )
    assert rev.status_code == 200
    assert rev.json()["review_status"] == "confirmed_suspicious"


def test_safe_validation_allowlist_separation_of_duties_and_execution(
    client: TestClient,
) -> None:
    owner = _register(client, "owner@chainshield.local", "Owner")
    analyst = _register(client, "analyst@chainshield.local", "Analyst")
    owner_headers = {"Authorization": f"Bearer {owner['access_token']}"}
    analyst_headers = {"Authorization": f"Bearer {analyst['access_token']}"}

    proj = client.post(
        "/api/v1/projects",
        json={"name": "Validation Lab Project", "ecosystems": ["pip"]},
        headers=owner_headers,
    ).json()
    project_id = proj["id"]
    client.post(
        f"/api/v1/projects/{project_id}/members",
        json={"email": "analyst@chainshield.local", "role": "security_analyst"},
        headers=owner_headers,
    )

    # Reject non-allowlisted target
    bad_target = client.post(
        f"/api/v1/projects/{project_id}/validation-jobs",
        json={
            "target_name": "https://evil-external.example.com",
            "tool_profile": "static_secret_and_pattern_check",
            "authorization_confirmed": True,
            "contact_email": "owner@chainshield.local",
        },
        headers=owner_headers,
    )
    assert bad_target.status_code == 403
    assert bad_target.json()["error"]["code"] == "target_not_allowlisted"

    # Request allow-listed local lab target
    job_res = client.post(
        f"/api/v1/projects/{project_id}/validation-jobs",
        json={
            "target_name": "vuln-python-app",
            "tool_profile": "static_secret_and_pattern_check",
            "authorization_confirmed": True,
            "contact_email": "owner@chainshield.local",
            "time_limit_seconds": 10,
        },
        headers=owner_headers,
    )
    assert job_res.status_code == 201
    job_id = job_res.json()["id"]
    assert job_res.json()["status"] == "pending_approval"

    # Owner cannot self-approve when another analyst exists
    self_approve = client.post(
        f"/api/v1/validation-jobs/{job_id}/approve",
        json={"note": "Trying self approve"},
        headers=owner_headers,
    )
    assert self_approve.status_code == 403
    assert self_approve.json()["error"]["code"] == "separation_of_duties_required"

    # Security analyst approves and executes safe static check
    approved = client.post(
        f"/api/v1/validation-jobs/{job_id}/approve",
        json={"note": "Approved for local lab fixture"},
        headers=analyst_headers,
    )
    assert approved.status_code == 200
    assert approved.json()["status"] == "completed"
    assert approved.json()["result_summary"]["finding_count"] >= 3


def test_attestation_pqc_tamper_detection_quantum_lab_and_reports(
    client: TestClient,
) -> None:
    assert run_pqc_self_test() is True

    owner = _register(client, "owner@chainshield.local", "Owner")
    headers = {"Authorization": f"Bearer {owner['access_token']}"}

    proj = client.post(
        "/api/v1/projects",
        json={"name": "Integrity & Reporting App", "ecosystems": ["pip"]},
        headers=headers,
    ).json()
    project_id = proj["id"]

    scan = client.post(
        f"/api/v1/projects/{project_id}/scans",
        files={"file": ("requirements.txt", b"Flask==2.2.2\n", "text/plain")},
        headers=headers,
    )
    assert scan.status_code == 201
    scan_id = scan.json()["id"]

    # Notifications generated on scan completion
    notif = client.get("/api/v1/notifications", headers=headers)
    assert notif.status_code == 200
    assert notif.json()["unread_count"] >= 1

    # Create attestation + ML-DSA-65 PQC signature
    att = client.post(
        f"/api/v1/projects/{project_id}/attestations",
        json={"scan_id": scan_id, "sign_with_pqc": True},
        headers=headers,
    )
    assert att.status_code == 201, att.text
    att_data = att.json()
    att_id = att_data["id"]
    assert att_data["signatures"][0]["algorithm"] == "ML-DSA-65 (FIPS 204)"
    assert att_data["signatures"][0]["test_vector_verified"] is True

    # Verify unmodified report passes
    ver_ok = client.post(f"/api/v1/attestations/{att_id}/verify", headers=headers)
    assert ver_ok.status_code == 200
    assert ver_ok.json()["overall_valid"] is True
    assert ver_ok.json()["pqc_signature_valid"] is True

    # Verify tampered report fails both digest & PQC signature
    ver_tamper = client.post(
        f"/api/v1/attestations/{att_id}/verify",
        json={"tamper_test_payload": '{"tampered": true}'},
        headers=headers,
    )
    assert ver_tamper.status_code == 200
    assert ver_tamper.json()["digest_matches"] is False
    assert ver_tamper.json()["pqc_signature_valid"] is False
    assert ver_tamper.json()["overall_valid"] is False

    # Quantum experiment vs classical baselines
    q_res = client.post(
        "/api/v1/quantum/experiments/run",
        json={"sample_count": 40, "shots": 512, "random_seed": 42},
        headers=headers,
    )
    assert q_res.status_code == 200, q_res.text
    q_data = q_res.json()
    assert q_data["feature_count"] == 4
    assert "accuracy" in q_data["quantum_metrics"]
    assert "accuracy" in q_data["classical_svm_metrics"]
    assert "accuracy" in q_data["classical_rf_metrics"]

    # Posture + JSON/CSV/PDF exports
    posture = client.get(f"/api/v1/projects/{project_id}/posture", headers=headers)
    assert posture.status_code == 200
    assert posture.json()["attestation_count"] == 1

    json_exp = client.get(
        f"/api/v1/projects/{project_id}/reports/export?format=json", headers=headers
    )
    assert json_exp.status_code == 200
    assert "evidence_hash" in json_exp.json()

    csv_exp = client.get(
        f"/api/v1/projects/{project_id}/reports/export?format=csv", headers=headers
    )
    assert csv_exp.status_code == 200
    assert "finding_id,priority,risk_score" in csv_exp.text

    pdf_exp = client.get(
        f"/api/v1/projects/{project_id}/reports/export?format=pdf", headers=headers
    )
    assert pdf_exp.status_code == 200
    assert pdf_exp.content.startswith(b"%PDF-")
