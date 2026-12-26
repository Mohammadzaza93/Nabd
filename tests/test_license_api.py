# -*- coding: utf-8 -*-
"""اختبارات عرض حالة الترخيص داخل API المصادق عليه."""
import time

import test_auth as auth
from license import generate_keypair, issue_license


def _license(monkeypatch, *, expires_at=None, token_override=None):
    private, public = generate_keypair()
    payload = {
        "license_id": "lic-test-001",
        "customer": "عميل تجريبي",
        "plan": "professional",
        "issued_at": time.time() - 60,
        "expires_at": expires_at if expires_at is not None else time.time() + 3600,
        "device_limit": 50,
        "features": ["alerts", "reports"],
    }
    token = token_override or issue_license(payload, private)
    monkeypatch.setenv("NABD_LICENSE_TOKEN", token)
    monkeypatch.setenv("NABD_LICENSE_PUBLIC_KEY", public)
    return token


def _admin():
    client, response = auth.login(auth.ADMIN, ip="10.0.0.22")
    assert response.status_code == 200
    return client


def test_license_status_requires_authentication(monkeypatch):
    _license(monkeypatch)
    client = auth.nabd.app.test_client()
    assert client.get("/api/license/status").status_code == 401


def test_license_status_restricted_to_admin(monkeypatch):
    _license(monkeypatch)
    client, response = auth.login(auth.VIEWER, ip="10.0.0.23")
    assert response.status_code == 200
    assert client.get("/api/license/status").status_code == 403


def test_license_status_unconfigured(monkeypatch):
    monkeypatch.delenv("NABD_LICENSE_TOKEN", raising=False)
    monkeypatch.delenv("NABD_LICENSE_PUBLIC_KEY", raising=False)
    monkeypatch.delenv("NABD_LICENSE_PUBLIC_KEY_FILE", raising=False)
    response = _admin().get("/api/license/status")
    assert response.status_code == 200
    data = response.get_json()
    assert data["ok"] is True and data["configured"] is False
    assert data["valid"] is False
    assert data["reason"] == "license_not_configured"
    assert data["state"] == "unconfigured" and data["warnings"] == []


def test_license_status_valid_without_secrets(monkeypatch):
    _license(monkeypatch)
    response = _admin().get("/api/license/status")
    data = response.get_json()
    assert response.status_code == 200
    assert data["configured"] is True and data["valid"] is True
    assert data["customer"] == "عميل تجريبي"
    assert data["plan"] == "professional"
    assert data["device_limit"] == 50
    assert "NABD_LICENSE_TOKEN" not in data
    assert "NABD_LICENSE_PUBLIC_KEY" not in data


def test_license_status_expired(monkeypatch):
    _license(monkeypatch, expires_at=time.time() - 1)
    data = _admin().get("/api/license/status").get_json()
    assert data["configured"] is True
    assert data["valid"] is False
    assert data["reason"] == "license_expired"
    assert data["plan"] == "professional"


def test_license_status_invalid_signature(monkeypatch):
    token = _license(monkeypatch)
    monkeypatch.setenv("NABD_LICENSE_TOKEN", token + "x")
    data = _admin().get("/api/license/status").get_json()
    assert data["configured"] is True
    assert data["valid"] is False
    assert data["reason"] in {"invalid_signature", "malformed_license"}


def test_license_status_public_key_from_file(monkeypatch, tmp_path):
    private, public = generate_keypair()
    payload = {
        "license_id": "lic-test-file",
        "customer": "عميل تجريبي",
        "plan": "professional",
        "issued_at": time.time() - 60,
        "expires_at": time.time() + 3600,
        "device_limit": 50,
        "features": ["alerts"],
    }
    key_file = tmp_path / "license-public.pem"
    key_file.write_text(public, encoding="utf-8")
    monkeypatch.setenv("NABD_LICENSE_TOKEN", issue_license(payload, private))
    monkeypatch.delenv("NABD_LICENSE_PUBLIC_KEY", raising=False)
    monkeypatch.setenv("NABD_LICENSE_PUBLIC_KEY_FILE", str(key_file))
    response = _admin().get("/api/license/status")
    data = response.get_json()
    assert response.status_code == 200
    assert data["configured"] is True and data["valid"] is True
    assert data["license_id"] == "lic-test-file"


def test_license_status_reports_soft_enforcement_state(monkeypatch):
    private, public = generate_keypair()
    payload = {
        "license_id": "lic-test-soft",
        "customer": "عميل تجريبي",
        "plan": "professional",
        "issued_at": time.time() - 60,
        "expires_at": time.time() + 5 * 86_400,
        "device_limit": 50,
        "features": ["alerts"],
    }
    monkeypatch.setenv("NABD_LICENSE_TOKEN", issue_license(payload, private))
    monkeypatch.setenv("NABD_LICENSE_PUBLIC_KEY", public)
    monkeypatch.delenv("NABD_LICENSE_PUBLIC_KEY_FILE", raising=False)
    data = _admin().get("/api/license/status").get_json()
    assert data["state"] == "expiring_soon"
    assert data["days_left"] == 5
    assert data["device_count"] >= 1
    assert data["warnings"] and data["warnings"][0]["code"] == "expiring_soon"
