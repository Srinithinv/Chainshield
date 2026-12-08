"""Tests for authentication, Argon2id, refresh rotation, rate limits, and admin RBAC."""

from fastapi.testclient import TestClient

from app.config import settings
from app.modules.auth.service import login_rate_limiter


def _register(client: TestClient, email: str, name: str, password: str = "StrongPass!123") -> dict:
    res = client.post(
        "/api/v1/auth/register",
        json={"email": email, "full_name": name, "password": password},
    )
    assert res.status_code == 201, res.text
    return res.json()


def test_first_user_is_admin_and_second_is_member(client: TestClient) -> None:
    first = _register(client, "admin@chainshield.local", "Alice Admin")
    second = _register(client, "dev@chainshield.local", "Bob Developer")

    assert first["user"]["global_role"] == "platform_admin"
    assert second["user"]["global_role"] == "member"

    dup = client.post(
        "/api/v1/auth/register",
        json={"email": "dev@chainshield.local", "full_name": "Dup", "password": "StrongPass!123"},
    )
    assert dup.status_code == 409
    assert dup.json()["error"]["code"] == "email_already_registered"


def test_login_refresh_rotation_and_reuse_detection(client: TestClient) -> None:
    _register(client, "alice@chainshield.local", "Alice")
    login_res = client.post(
        "/api/v1/auth/login",
        json={"email": "alice@chainshield.local", "password": "StrongPass!123"},
    )
    assert login_res.status_code == 200
    tokens1 = login_res.json()

    # Rotate refresh token
    refresh_res = client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": tokens1["refresh_token"]},
    )
    assert refresh_res.status_code == 200
    tokens2 = refresh_res.json()
    assert tokens2["refresh_token"] != tokens1["refresh_token"]

    # Reuse of already-rotated token must fail and revoke active sessions
    reuse_res = client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": tokens1["refresh_token"]},
    )
    assert reuse_res.status_code == 401
    assert reuse_res.json()["error"]["code"] == "refresh_token_reused"

    # Active token2 should now also be revoked
    after_reuse = client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": tokens2["refresh_token"]},
    )
    assert after_reuse.status_code == 401


def test_logout_revokes_refresh_token(client: TestClient) -> None:
    data = _register(client, "logout@chainshield.local", "Logout User")
    headers = {"Authorization": f"Bearer {data['access_token']}"}
    out = client.post(
        "/api/v1/auth/logout",
        json={"refresh_token": data["refresh_token"]},
        headers=headers,
    )
    assert out.status_code == 204

    refresh_after = client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": data["refresh_token"]},
    )
    assert refresh_after.status_code == 401


def test_login_rate_limiting(client: TestClient) -> None:
    _register(client, "ratelimit@chainshield.local", "Rate User")
    login_rate_limiter.reset()

    for _ in range(settings.login_rate_limit_max_attempts):
        r = client.post(
            "/api/v1/auth/login",
            json={"email": "ratelimit@chainshield.local", "password": "WrongPassword!"},
        )
        assert r.status_code == 401

    blocked = client.post(
        "/api/v1/auth/login",
        json={"email": "ratelimit@chainshield.local", "password": "StrongPass!123"},
    )
    assert blocked.status_code == 429
    assert blocked.json()["error"]["code"] == "rate_limited"


def test_admin_rbac_and_last_admin_protection(client: TestClient) -> None:
    admin = _register(client, "admin@chainshield.local", "Admin")
    member = _register(client, "member@chainshield.local", "Member")

    member_headers = {"Authorization": f"Bearer {member['access_token']}"}
    admin_headers = {"Authorization": f"Bearer {admin['access_token']}"}

    # Member cannot access admin user list or platform audit events
    assert client.get("/api/v1/users", headers=member_headers).status_code == 403
    assert client.get("/api/v1/admin/audit-events", headers=member_headers).status_code == 403

    # Last active admin cannot demote or disable themselves
    demote_self = client.patch(
        f"/api/v1/users/{admin['user']['id']}/role",
        json={"global_role": "member"},
        headers=admin_headers,
    )
    assert demote_self.status_code == 400
    assert demote_self.json()["error"]["code"] == "last_admin_protected"

    # Admin can promote member and check audit log recorded denied attempt
    promote = client.patch(
        f"/api/v1/users/{member['user']['id']}/role",
        json={"global_role": "platform_admin"},
        headers=admin_headers,
    )
    assert promote.status_code == 200
    assert promote.json()["global_role"] == "platform_admin"

    audit_res = client.get("/api/v1/admin/audit-events", headers=admin_headers)
    assert audit_res.status_code == 200
    actions = {item["action"] for item in audit_res.json()["items"]}
    assert "admin.access_denied" in actions
    assert "admin.user_role_updated" in actions
