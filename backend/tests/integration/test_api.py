"""End-to-end integration tests for Auth, Audit lifecycle, Filters, Exports, and Comparison."""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

SAMPLE_DIR = Path(__file__).resolve().parents[3] / "sample_data"


@pytest.fixture()
def client(tmp_path: Path):
    db_file = tmp_path / "test_cloudguard.db"
    os.environ["DATABASE_URL"] = f"sqlite:///{db_file}"
    os.environ["APP_ENV"] = "testing"
    os.environ["JWT_SECRET_KEY"] = "test-secret-key-for-pytest-only-32bytes-minimum!"
    os.environ["DEMO_MODE"] = "true"
    os.environ["DEMO_USER_EMAIL"] = "demo@cloudguard.dev"
    os.environ["DEMO_USER_PASSWORD"] = "DemoPass!2026"
    os.environ["SAMPLE_DATA_DIR"] = str(SAMPLE_DIR)
    os.environ["LOGIN_MAX_ATTEMPTS"] = "3"

    from app.api.deps import _get_login_limiter
    from app.core.config import get_settings

    get_settings.cache_clear()
    _get_login_limiter.cache_clear()

    from app.main import create_app

    app = create_app()
    with TestClient(app) as tc:
        yield tc

    get_settings.cache_clear()
    _get_login_limiter.cache_clear()


def _register_and_headers(client: TestClient, email: str = "analyst@example.com") -> dict[str, str]:
    res = client.post(
        "/api/auth/register",
        json={
            "full_name": "Test Analyst",
            "email": email,
            "password": "StrongPass!2026",
            "confirm_password": "StrongPass!2026",
        },
    )
    assert res.status_code == 201
    token = res.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


def test_health_and_unauthenticated_protection(client: TestClient):
    h = client.get("/api/health")
    assert h.status_code == 200
    assert h.json()["status"] == "ok"
    assert client.get("/api/audits").status_code == 401
    assert client.get("/api/rules").status_code == 401


def test_auth_validation_login_logout_and_rate_limit(client: TestClient):
    # Weak password rejected
    weak = client.post(
        "/api/auth/register",
        json={
            "full_name": "Bad Pw",
            "email": "weak@example.com",
            "password": "password",
            "confirm_password": "password",
        },
    )
    assert weak.status_code == 422

    # Valid registration + duplicate check
    headers = _register_and_headers(client, "user1@example.com")
    dup = client.post(
        "/api/auth/register",
        json={
            "full_name": "User One",
            "email": "user1@example.com",
            "password": "StrongPass!2026",
            "confirm_password": "StrongPass!2026",
        },
    )
    assert dup.status_code == 409

    # Profile & logout revocation
    assert client.get("/api/auth/me", headers=headers).status_code == 200
    assert client.post("/api/auth/logout", headers=headers).status_code == 200
    assert client.get("/api/auth/me", headers=headers).status_code == 401

    # Demo user login works
    ok_login = client.post(
        "/api/auth/login",
        json={"email": "demo@cloudguard.dev", "password": "DemoPass!2026", "remember_me": False},
    )
    assert ok_login.status_code == 200

    # Rate limit after 3 failures
    for _ in range(3):
        bad = client.post(
            "/api/auth/login",
            json={"email": "demo@cloudguard.dev", "password": "WrongPassword!1"},
        )
        assert bad.status_code == 401
    blocked = client.post(
        "/api/auth/login",
        json={"email": "demo@cloudguard.dev", "password": "WrongPassword!1"},
    )
    assert blocked.status_code == 429


def test_full_audit_lifecycle_compare_export_and_html_escape(client: TestClient):
    headers = _register_and_headers(client, "auditor@example.com")

    # Run AWS vulnerable demo fixture
    r1 = client.post("/api/audits/demo", json={"fixture_id": "aws-vulnerable"}, headers=headers)
    assert r1.status_code == 201
    a1 = r1.json()
    assert a1["findings_count"] >= 14
    assert a1["not_evaluated_count"] >= 4  # partial-metadata-bucket missing fields

    # Run AWS hardened v2 YAML demo fixture
    r2 = client.post("/api/audits/demo", json={"fixture_id": "aws-hardened-v2"}, headers=headers)
    assert r2.status_code == 201
    a2 = r2.json()
    assert a2["findings_count"] < a1["findings_count"]

    # Clean baseline produces 0 findings
    rc = client.post("/api/audits/demo", json={"fixture_id": "clean-baseline"}, headers=headers)
    assert rc.status_code == 201
    assert rc.json()["findings_count"] == 0

    # Compare baseline vs hardened v2
    cmp_res = client.get(
        f"/api/audits/compare?baseline_id={a1['id']}&current_id={a2['id']}",
        headers=headers,
    )
    assert cmp_res.status_code == 200
    summary = cmp_res.json()["summary"]
    assert summary["resolved"] > 0
    assert summary["new"] >= 1  # i-new-staging-api public IP
    assert summary["unchanged"] >= 1  # ops-admin-legacy access_key_age_days=120

    # Filters
    f_crit = client.get(f"/api/audits/{a1['id']}/findings?severity=CRITICAL", headers=headers)
    assert f_crit.status_code == 200
    assert all(item["severity"] == "CRITICAL" for item in f_crit.json()["items"])

    # Exports (JSON / CSV / HTML)
    for fmt in ("json", "csv", "html"):
        exp = client.get(f"/api/audits/{a1['id']}/export?format={fmt}", headers=headers)
        assert exp.status_code == 200
        assert "attachment;" in exp.headers["content-disposition"]

    # Upload snapshot containing HTML/XSS string and verify HTML export escapes it
    xss_bytes = (
        b'{"provider":"aws","resources":[{"resource_id":"b-xss","resource_type":"storage_bucket",'
        b'"name":"<script>alert(1)</script>","configuration":{"public_access":true}}]}'
    )
    up = client.post(
        "/api/audits",
        files={"file": ("xss_test.json", xss_bytes, "application/json")},
        data={"provider": "aws", "audit_name": "<b>XSS Check</b>"},
        headers=headers,
    )
    assert up.status_code == 201
    html_exp = client.get(f"/api/audits/{up.json()['id']}/export?format=html", headers=headers)
    assert b"<script>alert(1)</script>" not in html_exp.content
    assert b"&lt;script&gt;alert(1)&lt;/script&gt;" in html_exp.content
    assert b"&lt;b&gt;XSS Check&lt;/b&gt;" in html_exp.content

    # User isolation: another user cannot access auditor's scan
    other_headers = _register_and_headers(client, "other@example.com")
    assert client.get(f"/api/audits/{a1['id']}", headers=other_headers).status_code == 404
