# -*- coding: utf-8 -*-
"""Signed offline license primitives for commercial Nabd deployments.

The application only needs the public key to verify a license. The private key
stays with the seller and is never shipped in the customer deployment.
"""
from __future__ import annotations

import base64
import json
import math
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

PREFIX = "NABD-LIC1"
MAX_FUTURE_SKEW_SECONDS = 300


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _unb64(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def _canonical(payload: dict[str, Any]) -> bytes:
    return json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def generate_keypair() -> tuple[str, str]:
    """Return (private_pem, public_pem) for the seller's offline key store."""
    private = Ed25519PrivateKey.generate()
    public = private.public_key()
    private_pem = private.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("ascii")
    public_pem = public.public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")
    return private_pem, public_pem


def issue_license(payload: dict[str, Any], private_pem: str) -> str:
    """Create a compact signed license token using the seller's private key."""
    required = {"license_id", "customer", "plan", "issued_at", "expires_at"}
    missing = sorted(required - set(payload))
    if missing:
        raise ValueError("missing license fields: " + ", ".join(missing))
    body = _b64(_canonical(payload))
    private = serialization.load_pem_private_key(private_pem.encode("ascii"), password=None)
    if not isinstance(private, Ed25519PrivateKey):
        raise ValueError("license key must be Ed25519")
    return f"{PREFIX}.{body}.{_b64(private.sign(body.encode('ascii')))}"


@dataclass(frozen=True)
class LicenseStatus:
    valid: bool
    reason: str
    payload: dict[str, Any] | None = None


def verify_license(token: str, public_pem: str, *, now: float | None = None) -> LicenseStatus:
    """Verify format, signature and lifetime without contacting a remote service."""
    try:
        prefix, body, signature = str(token or "").split(".", 2)
        if prefix != PREFIX:
            return LicenseStatus(False, "unsupported_license_format")
        payload = json.loads(_unb64(body).decode("utf-8"))
        if not isinstance(payload, dict):
            return LicenseStatus(False, "invalid_payload")
        # PEM يصل غالباً من متغير بيئة بسطر واحد فيه \n حرفية بدل فواصل الأسطر.
        pem_text = str(public_pem or "").replace("\\n", "\n").strip()
        public = serialization.load_pem_public_key(pem_text.encode("ascii"))
        if not isinstance(public, Ed25519PublicKey):
            return LicenseStatus(False, "invalid_public_key")
        public.verify(_unb64(signature), body.encode("ascii"))
        issued = float(payload["issued_at"])
        expires = float(payload["expires_at"])
    except (ValueError, KeyError, TypeError, json.JSONDecodeError,
            InvalidSignature) as exc:
        reason = "invalid_signature" if isinstance(exc, InvalidSignature) else "malformed_license"
        return LicenseStatus(False, reason)
    if not (math.isfinite(issued) and math.isfinite(expires)) or expires <= issued:
        return LicenseStatus(False, "invalid_lifetime", payload)
    current = time.time() if now is None else float(now)
    if issued > current + MAX_FUTURE_SKEW_SECONDS:
        return LicenseStatus(False, "issued_in_future", payload)
    if expires <= current:
        return LicenseStatus(False, "license_expired", payload)
    return LicenseStatus(True, "ok", payload)


def iso_timestamp(value: float) -> str:
    """Format Unix seconds for support tickets and customer-facing status."""
    return datetime.fromtimestamp(float(value), tz=timezone.utc).isoformat().replace("+00:00", "Z")
