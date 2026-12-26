# -*- coding: utf-8 -*-
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from license import generate_keypair, issue_license, verify_license  # noqa: E402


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
