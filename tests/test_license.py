# -*- coding: utf-8 -*-
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from license import (  # noqa: E402
    assess_license, generate_keypair, issue_license, verify_license)


def _payload(now=1_700_000_000):
    return {
        "license_id": "LIC-DEMO-001",
        "customer": "شركة تجريبية",
        "plan": "professional",
        "issued_at": now,
        "expires_at": now + 86_400,
        "device_limit": 250,
        "features": ["snmp", "reports", "topology"],
    }


def test_signed_license_round_trip():
    private, public = generate_keypair()
    token = issue_license(_payload(), private)
    result = verify_license(token, public, now=1_700_000_100)
    assert result.valid is True
    assert result.reason == "ok"
    assert result.payload["customer"] == "شركة تجريبية"


def test_tampering_is_rejected():
    private, public = generate_keypair()
    token = issue_license(_payload(), private)
    prefix, body, signature = token.split(".")
    tampered = f"{prefix}.{body[:-1]}{'A' if body[-1] != 'A' else 'B'}.{signature}"
    result = verify_license(tampered, public, now=1_700_000_100)
    assert result.valid is False
    assert result.reason in {"invalid_signature", "malformed_license"}


def test_expired_license_is_rejected():
    private, public = generate_keypair()
    token = issue_license(_payload(now=1_700_000_000), private)
    result = verify_license(token, public, now=1_700_100_000)
    assert result.valid is False
    assert result.reason == "license_expired"


def test_wrong_public_key_is_rejected():
    private, _ = generate_keypair()
    _, other_public = generate_keypair()
    token = issue_license(_payload(), private)
    result = verify_license(token, other_public, now=1_700_000_100)
    assert result.valid is False
    assert result.reason == "invalid_signature"


def test_public_key_with_escaped_newlines_is_accepted():
    # PEM في متغير بيئة بسطر واحد: \n حرفية بدل فواصل الأسطر.
    private, public = generate_keypair()
    token = issue_license(_payload(), private)
    escaped = public.replace("\n", "\\n")
    result = verify_license(token, escaped, now=1_700_000_100)
    assert result.valid is True
    assert result.reason == "ok"


def test_non_positive_lifetime_is_rejected():
    private, public = generate_keypair()
    payload = _payload()
    payload["expires_at"] = payload["issued_at"]
    token = issue_license(payload, private)
    result = verify_license(token, public, now=1_700_000_100)
    assert result.valid is False
    assert result.reason == "invalid_lifetime"


def _assess(now, *, expires_in_days=365, device_limit=10, device_count=3):
    private, public = generate_keypair()
    payload = _payload(now)
    payload["issued_at"] = now - 400 * 86_400
    payload["expires_at"] = now + expires_in_days * 86_400
    payload["device_limit"] = device_limit
    token = issue_license(payload, private)
    result = verify_license(token, public, now=now)
    return assess_license(result, device_count, now=now)


def test_soft_enforcement_ok_state():
    assessed = _assess(1_700_000_000)
    assert assessed["state"] == "ok"
    assert assessed["warnings"] == []
    assert assessed["over_by"] == 0


def test_soft_enforcement_expiring_soon_warns_only():
    assessed = _assess(1_700_000_000, expires_in_days=10)
    assert assessed["state"] == "expiring_soon"
    assert assessed["days_left"] == 10
    assert [w["code"] for w in assessed["warnings"]] == ["expiring_soon"]


def test_soft_enforcement_grace_then_expired():
    grace = _assess(1_700_000_000, expires_in_days=-3)
    assert grace["state"] == "grace"
    expired = _assess(1_700_000_000, expires_in_days=-30)
    assert expired["state"] == "expired"
    assert expired["warnings"][0]["level"] == "error"


def test_soft_enforcement_over_limit_counts_devices():
    assessed = _assess(1_700_000_000, device_limit=10, device_count=13)
    assert assessed["state"] == "over_limit"
    assert assessed["over_by"] == 3
    assert assessed["device_count"] == 13


def test_malformed_token_never_raises():
    _, public = generate_keypair()
    for token in ("NABD-LIC1.!!!!.!!!!", "NABD-LIC1." + ("A" * 70_000)):
        result = verify_license(token, public)
        assert result.valid is False
        assert result.reason == "malformed_license"


def test_non_finite_lifetime_is_rejected():
    private, public = generate_keypair()
    payload = _payload()
    payload["expires_at"] = "nan"
    token = issue_license(payload, private)
    result = verify_license(token, public)
    assert result.valid is False
    assert result.reason == "invalid_lifetime"


def test_issue_rejects_missing_required_claim():
    private, _ = generate_keypair()
    payload = _payload()
    del payload["customer"]
    try:
        issue_license(payload, private)
    except ValueError as exc:
        assert "customer" in str(exc)
    else:
        raise AssertionError("issue_license accepted a missing required claim")
