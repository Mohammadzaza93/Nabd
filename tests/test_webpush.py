# -*- coding: utf-8 -*-
"""Web Push: VAPID, subscription store, RFC 8291 encryption round-trip."""
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: E402
from cryptography.hazmat.primitives.kdf.hkdf import HKDF  # noqa: E402

from backend.services.webpush import WebPushService, _b64d, _b64u  # noqa: E402


def _browser_subscription():
    """Simulate a browser: UA keypair + auth secret."""
    ua = ec.generate_private_key(ec.SECP256R1())
    nums = ua.public_key().public_numbers()
    public = b"\x04" + nums.x.to_bytes(32, "big") + nums.y.to_bytes(32, "big")
    auth = os.urandom(16)
    sub = {"endpoint": "https://push.example.com/send/abc",
           "keys": {"p256dh": _b64u(public), "auth": _b64u(auth)}}
    return ua, public, auth, sub


def _decrypt(ua, ua_public, auth, body):
    salt, idlen = body[:16], body[20]
    server_public = body[21:21 + idlen]
    ciphertext = body[21 + idlen:]
    server_key = ec.EllipticCurvePublicNumbers(
        int.from_bytes(server_public[1:33], "big"),
        int.from_bytes(server_public[33:65], "big"),
        ec.SECP256R1()).public_key()
    shared = ua.exchange(ec.ECDH(), server_key)

    def hkdf(salt_, ikm, info, length):
        return HKDF(algorithm=hashes.SHA256(), length=length,
                    salt=salt_, info=info).derive(ikm)

    ikm = hkdf(auth, shared,
               b"WebPush: info\x00" + ua_public + server_public, 32)
    cek = hkdf(salt, ikm, b"Content-Encoding: aes128gcm\x00", 16)
    nonce = hkdf(salt, ikm, b"Content-Encoding: nonce\x00", 12)
    plain = AESGCM(cek).decrypt(nonce, ciphertext, None)
    assert plain.endswith(b"\x02")
    return plain[:-1]


class _Resp:
    def __init__(self, code):
        self.status_code = code
        self.text = ""


class _Session:
    def __init__(self, code=201):
        self.code = code
        self.calls = []

    def post(self, url, data=None, timeout=None, headers=None):
        self.calls.append((url, data, headers))
        return _Resp(self.code)


def test_subscribe_send_and_decrypt(tmp_path):
    ua, public, auth, sub = _browser_subscription()
    session = _Session()
    svc = WebPushService(str(tmp_path / "webpush.json"), session=session)
    assert len(_b64d(svc.public_key_b64())) == 65
    assert svc.subscribe(sub)
    assert not svc.subscribe({"endpoint": "http://x", "keys": {}})
    assert svc.count() == 1
    assert svc.send_all("جهاز متوقف") == 1
    url, body, headers = session.calls[0]
    assert headers["Content-Encoding"] == "aes128gcm"
    assert headers["Authorization"].startswith("vapid t=")
    payload = json.loads(_decrypt(ua, public, auth, body))
    assert payload["body"] == "جهاز متوقف"
    # state file is private and survives reload
    assert oct(os.stat(tmp_path / "webpush.json").st_mode)[-3:] == "600"
    svc2 = WebPushService(str(tmp_path / "webpush.json"), session=session)
    assert svc2.count() == 1
    assert svc2.public_key_b64() == svc.public_key_b64()


def test_dead_subscription_pruned(tmp_path):
    _, _, _, sub = _browser_subscription()
    svc = WebPushService(str(tmp_path / "webpush.json"),
                         session=_Session(code=410))
    svc.subscribe(sub)
    assert svc.send_all("x") == 0
    assert svc.count() == 0
