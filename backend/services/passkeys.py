# -*- coding: utf-8 -*-
"""مفاتيح المرور (WebAuthn/Passkeys) بلا تبعيات إضافية.

يدعم attestation بصيغة none ومفاتيح ES256 (P-256) — وهي ما تنتجه
المتصفحات والهواتف لمفاتيح المرور القابلة للمزامنة. التحقق كامل:
التحدي، الأصل، بصمة RP، أعلام الحضور/التحقق، وعدّاد التوقيع، وتوقيع
ECDSA على authenticatorData + بصمة clientDataJSON.
"""
from __future__ import annotations

import base64
import hashlib
import json
import secrets
import struct
import threading
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature, encode_dss_signature)

CHALLENGE_TTL = 300
_challenges = {}
_lock = threading.Lock()


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def unb64url(text: str) -> bytes:
    text = str(text or "")
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def new_challenge(purpose: str, username: str | None = None) -> str:
    challenge = secrets.token_urlsafe(32)
    now = time.time()
    with _lock:
        for key in [k for k, v in _challenges.items()
                    if v["expires"] <= now]:
            del _challenges[key]
        _challenges[challenge] = {"purpose": purpose, "username": username,
                                  "expires": now + CHALLENGE_TTL}
    return challenge


def take_challenge(challenge: str, purpose: str):
    with _lock:
        rec = _challenges.pop(challenge, None)
    if not rec or rec["purpose"] != purpose or rec["expires"] <= time.time():
        return None
    return rec


# --- CBOR (فك ترميز فقط، ما يكفي لـ attestation وCOSE) -------------------
def _cbor(data: bytes, pos: int = 0):
    head = data[pos]
    pos += 1
    major, minor = head >> 5, head & 0x1F
    if minor < 24:
        value = minor
    elif minor == 24:
        value = data[pos]
        pos += 1
    elif minor == 25:
        value = struct.unpack(">H", data[pos:pos + 2])[0]
        pos += 2
    elif minor == 26:
        value = struct.unpack(">I", data[pos:pos + 4])[0]
        pos += 4
    elif minor == 27:
        value = struct.unpack(">Q", data[pos:pos + 8])[0]
        pos += 8
    else:
        raise ValueError("CBOR غير مدعوم")
    if major == 0:
        return value, pos
    if major == 1:
        return -1 - value, pos
    if major == 2:
        return data[pos:pos + value], pos + value
    if major == 3:
        return data[pos:pos + value].decode("utf-8"), pos + value
    if major == 4:
        items = []
        for _ in range(value):
            item, pos = _cbor(data, pos)
            items.append(item)
        return items, pos
    if major == 5:
        mapping = {}
        for _ in range(value):
            key, pos = _cbor(data, pos)
            item, pos = _cbor(data, pos)
            mapping[key] = item
        return mapping, pos
    if major == 7:
        return {20: False, 21: True, 22: None}.get(minor, value), pos
    raise ValueError("CBOR غير مدعوم")


def _parse_auth_data(data: bytes):
    if len(data) < 37:
        raise ValueError("بيانات المصادقة قصيرة")
    rp_hash = data[:32]
    flags = data[32]
    counter = struct.unpack(">I", data[33:37])[0]
    rest = data[37:]
    credential_id = public_key = None
    if flags & 0x40:  # AT: attested credential data
        if len(rest) < 18:
            raise ValueError("بيانات الاعتماد ناقصة")
        cred_len = struct.unpack(">H", rest[16:18])[0]
        credential_id = rest[18:18 + cred_len]
        cose, _ = _cbor(rest, 18 + cred_len)
        if cose.get(1) != 2 or cose.get(3) != -7 or cose.get(-1) != 1:
            raise ValueError("نوع مفتاح غير مدعوم (ES256 فقط)")
        x, y = cose.get(-2), cose.get(-3)
        if not (isinstance(x, bytes) and isinstance(y, bytes)
                and len(x) == len(y) == 32):
            raise ValueError("مفتاح عام غير صالح")
        public_key = (x, y)
    return rp_hash, flags, counter, credential_id, public_key


def _check_client_data(raw: bytes, expected_type: str, origin: str):
    client = json.loads(raw.decode("utf-8"))
    if client.get("type") != expected_type:
        raise ValueError("نوع طلب WebAuthn غير متوقع")
    if client.get("origin") != origin:
        raise ValueError("أصل الطلب غير مطابق")
    return client.get("challenge") or ""


def verify_registration(*, attestation_object: bytes, client_data: bytes,
                        origin: str, rp_id: str):
    """يعيد (credential_id, x, y, counter, challenge)."""
    attestation, _ = _cbor(attestation_object)
    if attestation.get("fmt") != "none":
        raise ValueError("صيغة attestation غير مدعومة (none فقط)")
    challenge = _check_client_data(
        client_data, "webauthn.create", origin)
    rp_hash, flags, counter, cred_id, public_key = _parse_auth_data(
        attestation.get("authData") or b"")
    if rp_hash != hashlib.sha256(rp_id.encode()).digest():
        raise ValueError("بصمة RP غير مطابقة")
    if not flags & 0x01:
        raise ValueError("حضور المستخدم غير مؤكد")
    if not cred_id or not public_key:
        raise ValueError("بيانات الاعتماد ناقصة")
    return cred_id, public_key[0], public_key[1], counter, challenge


def verify_assertion(*, credential: dict, authenticator_data: bytes,
                     client_data: bytes, signature: bytes,
                     origin: str, rp_id: str):
    """يعيد (counter, challenge) بعد التحقق من التوقيع."""
    challenge = _check_client_data(client_data, "webauthn.get", origin)
    rp_hash, flags, counter, _, _ = _parse_auth_data(authenticator_data)
    if rp_hash != hashlib.sha256(rp_id.encode()).digest():
        raise ValueError("بصمة RP غير مطابقة")
    if not flags & 0x01:
        raise ValueError("حضور المستخدم غير مؤكد")
    x = int.from_bytes(unb64url(credential["x"]), "big")
    y = int.from_bytes(unb64url(credential["y"]), "big")
    public_key = ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1())
    signed = authenticator_data + hashlib.sha256(client_data).digest()
    try:
        r, s = decode_dss_signature(signature)
        public_key.public_key().verify(
            encode_dss_signature(r, s), signed,
            ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, ValueError):
        raise ValueError("توقيع مفتاح المرور غير صالح") from None
    stored = int(credential.get("counter") or 0)
    if counter and stored and counter <= stored:
        raise ValueError("عدّاد التوقيع تراجع — احتمال استنساخ المفتاح")
    return counter, challenge
