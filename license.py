# -*- coding: utf-8 -*-
"""Signed offline license primitives for commercial Nabd deployments.

The application only needs the public key to verify a license. The private key
stays with the seller and is never shipped in the customer deployment.
"""
from __future__ import annotations

import base64
import binascii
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
MAX_TOKEN_LENGTH = 64 * 1024
REQUIRED_PAYLOAD_FIELDS = {"license_id", "customer", "plan", "issued_at", "expires_at"}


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
        raw_token = str(token or "")
        if not raw_token or len(raw_token) > MAX_TOKEN_LENGTH:
            return LicenseStatus(False, "malformed_license")
        prefix, body, signature = raw_token.split(".", 2)
        if prefix != PREFIX:
            return LicenseStatus(False, "unsupported_license_format")
        payload = json.loads(_unb64(body).decode("utf-8"))
        if not isinstance(payload, dict):
            return LicenseStatus(False, "invalid_payload")
        if not REQUIRED_PAYLOAD_FIELDS.issubset(payload):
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
            InvalidSignature, binascii.Error, UnicodeDecodeError,
            OverflowError, AttributeError) as exc:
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


# --- Soft enforcement: warnings and grace only, never blocking. ---
EXPIRY_WARN_DAYS = 30
EXPIRY_URGENT_DAYS = 7
GRACE_DAYS = 14
SECONDS_PER_DAY = 86400


def public_key_from_env() -> str:
    """Public key from NABD_LICENSE_PUBLIC_KEY or the file it points to."""
    import os

    key = os.environ.get("NABD_LICENSE_PUBLIC_KEY", "").strip()
    if key:
        return key
    path = os.environ.get("NABD_LICENSE_PUBLIC_KEY_FILE", "").strip()
    if path:
        try:
            with open(path, encoding="utf-8") as fh:
                return fh.read().strip()
        except OSError:
            return ""
    return ""


def assess_license(result: LicenseStatus, device_count: int,
                   now: float | None = None) -> dict[str, Any]:
    """Classify a verified license for soft-enforcement warnings.

    Returns state/days_left/over_by/warnings. Nothing here blocks usage:
    monitoring, alerts and adding devices keep working in every state.
    """
    current = time.time() if now is None else float(now)
    payload = result.payload or {}
    warnings: list[dict[str, str]] = []

    limit = payload.get("device_limit")
    try:
        limit = int(limit) if limit is not None else None
    except (TypeError, ValueError):
        limit = None
    if limit is not None and limit <= 0:
        limit = None
    count = max(0, int(device_count or 0))
    over_by = max(0, count - limit) if limit is not None else 0
    if over_by:
        warnings.append({
            "code": "over_limit", "level": "warn",
            "message": f"تستخدم {count} جهازاً بينما حد الترخيص {limit} "
                       f"(تجاوز بمقدار {over_by}). المراقبة مستمرة، "
                       "ويُفضّل ترقية الخطة.",
        })

    expires = payload.get("expires_at")
    try:
        expires = float(expires) if expires is not None else None
    except (TypeError, ValueError):
        expires = None
    days_left = None
    if expires is not None and math.isfinite(expires):
        days_left = math.ceil((expires - current) / SECONDS_PER_DAY)

    if result.reason not in ("ok", "license_expired"):
        state = "invalid"
        warnings.insert(0, {
            "code": "invalid", "level": "error",
            "message": "تعذر التحقق من الترخيص. المراقبة مستمرة، "
                       "ويُرجى مراجعة إعدادات الترخيص.",
        })
    elif days_left is not None and days_left <= -GRACE_DAYS:
        state = "expired"
        warnings.insert(0, {
            "code": "expired", "level": "error",
            "message": f"انتهى الترخيص منذ {abs(days_left)} يوماً وتجاوز "
                       "فترة السماح. المراقبة مستمرة، ويُرجى التجديد.",
        })
    elif days_left is not None and days_left <= 0:
        state = "grace"
        warnings.insert(0, {
            "code": "grace", "level": "warn",
            "message": "انتهى الترخيص وأنت في فترة السماح "
                       f"({GRACE_DAYS + days_left} يوماً متبقية منها). "
                       "المراقبة مستمرة، ويُرجى التجديد قريباً.",
        })
    elif over_by:
        state = "over_limit"
    elif days_left is not None and days_left <= EXPIRY_WARN_DAYS:
        state = "expiring_soon"
        level = "error" if days_left <= EXPIRY_URGENT_DAYS else "warn"
        warnings.insert(0, {
            "code": "expiring_soon", "level": level,
            "message": f"ينتهي الترخيص خلال {days_left} يوماً. "
                       "يُفضّل التجديد قبل الانتهاء.",
        })
    else:
        state = "ok"

    return {
        "state": state,
        "device_count": count,
        "device_limit": limit,
        "over_by": over_by,
        "days_left": days_left,
        "grace_days": GRACE_DAYS,
        "warnings": warnings,
    }


def current_license_assessment(device_count: int,
                               now: float | None = None) -> dict[str, Any]:
    """Assess the license configured via environment, for status surfaces."""
    import os

    token = os.environ.get("NABD_LICENSE_TOKEN", "").strip()
    public_key = public_key_from_env()
    if not token or not public_key:
        return {
            "configured": False, "valid": False,
            "reason": "license_not_configured", "state": "unconfigured",
            "device_count": max(0, int(device_count or 0)),
            "device_limit": None, "over_by": 0, "days_left": None,
            "grace_days": GRACE_DAYS, "warnings": [],
            "license_id": None, "customer": None, "plan": None,
            "expires_at": None, "features": [],
        }
    result = verify_license(token, public_key, now=now)
    payload = result.payload or {}
    assessed = assess_license(result, device_count, now=now)
    return {
        "configured": True, "valid": result.valid, "reason": result.reason,
        "license_id": payload.get("license_id"),
        "customer": payload.get("customer"), "plan": payload.get("plan"),
        "expires_at": payload.get("expires_at"),
        "features": payload.get("features") or [],
        **assessed,
    }
