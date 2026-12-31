# -*- coding: utf-8 -*-
"""Web Push (RFC 8291/8292): VAPID keys, subscriptions, encrypted sends.

Self-contained on top of ``cryptography`` + ``requests`` — no extra deps.
State (VAPID private key + browser subscriptions) lives in one JSON file
next to the config, written with 0600 permissions. Sending is best-effort:
dead subscriptions (404/410) are pruned, other failures are logged.
"""
from __future__ import annotations

import base64
import json
import os
import threading
import time
from urllib.parse import urlsplit

import requests
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _b64d(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _hkdf(salt, ikm, info, length):
    return HKDF(algorithm=hashes.SHA256(), length=length,
                salt=salt, info=info).derive(ikm)


def encrypt_payload(subscription: dict, payload: bytes) -> bytes:
    """RFC 8291 aes128gcm content encoding for one subscription."""
    ua_public = _b64d(subscription["keys"]["p256dh"])
    auth_secret = _b64d(subscription["keys"]["auth"])
    server_key = ec.generate_private_key(ec.SECP256R1())
    server_public = server_key.public_key().public_numbers()
    server_public_bytes = (b"\x04" + server_public.x.to_bytes(32, "big")
                           + server_public.y.to_bytes(32, "big"))
    ua_key = ec.EllipticCurvePublicNumbers(
        int.from_bytes(ua_public[1:33], "big"),
        int.from_bytes(ua_public[33:65], "big"), ec.SECP256R1()).public_key()
    shared = server_key.exchange(ec.ECDH(), ua_key)
    key_info = b"WebPush: info\x00" + ua_public + server_public_bytes
    ikm = _hkdf(auth_secret, shared, key_info, 32)
    salt = os.urandom(16)
    cek = _hkdf(salt, ikm, b"Content-Encoding: aes128gcm\x00", 16)
    nonce = _hkdf(salt, ikm, b"Content-Encoding: nonce\x00", 12)
    ciphertext = AESGCM(cek).encrypt(nonce, payload + b"\x02", None)
    header = salt + (4096).to_bytes(4, "big") + bytes([len(server_public_bytes)]) \
        + server_public_bytes
    return header + ciphertext


class WebPushService:
    def __init__(self, state_path, *, log=lambda *a: None, session=None):
        self._path = state_path
        self._log = log
        self._session = session or requests.Session()
        self._lock = threading.Lock()
        self._state = self._load()

    # ---------------------------------------------------------- state
    def _load(self):
        try:
            with open(self._path, encoding="utf-8") as fh:
                state = json.load(fh)
            if state.get("private_key") and isinstance(
                    state.get("subscriptions"), list):
                return state
        except Exception:
            pass
        key = ec.generate_private_key(ec.SECP256R1())
        pem = key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()).decode()
        state = {"private_key": pem, "subscriptions": []}
        self._save(state)
        return state

    def _save(self, state=None):
        state = state or self._state
        tmp = self._path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(state, fh)
        os.replace(tmp, self._path)

    def _private_key(self):
        return serialization.load_pem_private_key(
            self._state["private_key"].encode(), password=None)

    def public_key_b64(self) -> str:
        numbers = self._private_key().public_key().public_numbers()
        raw = (b"\x04" + numbers.x.to_bytes(32, "big")
               + numbers.y.to_bytes(32, "big"))
        return _b64u(raw)

    # -------------------------------------------------- subscriptions
    def subscribe(self, subscription: dict) -> bool:
        endpoint = (subscription or {}).get("endpoint", "")
        keys = (subscription or {}).get("keys") or {}
        if not endpoint.startswith("https://") or not keys.get("p256dh") \
                or not keys.get("auth"):
            return False
        with self._lock:
            subs = [s for s in self._state["subscriptions"]
                    if s.get("endpoint") != endpoint]
            subs.append({"endpoint": endpoint, "keys": {
                "p256dh": keys["p256dh"], "auth": keys["auth"]}})
            self._state["subscriptions"] = subs[-50:]
            self._save()
        return True

    def unsubscribe(self, endpoint: str) -> bool:
        with self._lock:
            before = len(self._state["subscriptions"])
            self._state["subscriptions"] = [
                s for s in self._state["subscriptions"]
                if s.get("endpoint") != endpoint]
            self._save()
            return len(self._state["subscriptions"]) != before

    def count(self) -> int:
        return len(self._state["subscriptions"])

    # ---------------------------------------------------------- send
    def _vapid_headers(self, endpoint: str) -> dict:
        origin = "{0.scheme}://{0.netloc}".format(urlsplit(endpoint))
        header = _b64u(json.dumps(
            {"typ": "JWT", "alg": "ES256"}).encode())
        claims = _b64u(json.dumps({
            "aud": origin, "exp": int(time.time()) + 12 * 3600,
            "sub": "mailto:admin@nabd.local"}).encode())
        signing_input = f"{header}.{claims}".encode()
        der = self._private_key().sign(
            signing_input, ec.ECDSA(hashes.SHA256()))
        r, s = decode_dss_signature(der)
        signature = _b64u(r.to_bytes(32, "big") + s.to_bytes(32, "big"))
        return {"Authorization":
                f"vapid t={header}.{claims}.{signature}, "
                f"k={self.public_key_b64()}"}

    def send_all(self, text: str, title: str = "Nabd") -> int:
        """Push to every subscription; returns successful deliveries."""
        payload = json.dumps(
            {"title": title, "body": str(text)[:500], "url": "/"},
            ensure_ascii=False).encode()
        sent, dead = 0, []
        for sub in list(self._state["subscriptions"]):
            try:
                body = encrypt_payload(sub, payload)
                resp = self._session.post(
                    sub["endpoint"], data=body, timeout=15, headers={
                        **self._vapid_headers(sub["endpoint"]),
                        "Content-Encoding": "aes128gcm",
                        "Content-Type": "application/octet-stream",
                        "TTL": "86400", "Urgency": "high"})
                if resp.status_code in (200, 201, 202):
                    sent += 1
                elif resp.status_code in (404, 410):
                    dead.append(sub["endpoint"])
                else:
                    self._log(f"webpush: {resp.status_code} "
                              f"{resp.text[:100]}")
            except Exception as exc:  # best-effort channel
                self._log(f"webpush: {exc}")
        for endpoint in dead:
            self.unsubscribe(endpoint)
        return sent
