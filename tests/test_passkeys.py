# -*- coding: utf-8 -*-
"""Passkeys with a simulated ES256 authenticator."""
import hashlib
import json
import struct
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from backend.services import passkeys as pk  # noqa: E402
from backend.services import users  # noqa: E402

ORIGIN = "https://nabd.example"
RP = "nabd.example"


def _cbor(value):
    if isinstance(value, int):
        if value >= 0:
            return _head(0, value)
        return _head(1, -1 - value)
    if isinstance(value, bytes):
        return _head(2, len(value)) + value
    if isinstance(value, str):
        raw = value.encode()
        return _head(3, len(raw)) + raw
    if isinstance(value, dict):
        out = _head(5, len(value))
        for key, item in value.items():
            out += _cbor(key) + _cbor(item)
        return out
    raise TypeError(value)


def _head(major, value):
    if value < 24:
        return bytes([(major << 5) | value])
    if value < 256:
        return bytes([(major << 5) | 24, value])
    return bytes([(major << 5) | 25]) + struct.pack(">H", value)


class Authenticator:
    def __init__(self):
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.cred_id = b"test-credential-id-01"
        self.counter = 0

    def _client_data(self, kind, challenge):
        return json.dumps({"type": kind, "challenge": challenge,
                           "origin": ORIGIN}).encode()

    def register(self, challenge):
        numbers = self.key.public_key().public_numbers()
        cose = {1: 2, 3: -7, -1: 1,
                -2: numbers.x.to_bytes(32, "big"),
                -3: numbers.y.to_bytes(32, "big")}
        auth = (hashlib.sha256(RP.encode()).digest() + bytes([0x45])
                + struct.pack(">I", self.counter) + b"\x00" * 16
                + struct.pack(">H", len(self.cred_id)) + self.cred_id
                + _cbor(cose))
        attestation = _cbor({"fmt": "none", "attStmt": {}, "authData": auth})
        return attestation, self._client_data("webauthn.create", challenge)

    def assert_(self, challenge):
        self.counter += 1
        auth = (hashlib.sha256(RP.encode()).digest() + bytes([0x05])
                + struct.pack(">I", self.counter))
        client = self._client_data("webauthn.get", challenge)
        signature = self.key.sign(
            auth + hashlib.sha256(client).digest(),
            ec.ECDSA(hashes.SHA256()))
        return auth, client, signature


def test_passkey_round_trip(tmp_path):
    path = str(tmp_path / "users.json")
    users.create_user(path, "ahmad", "secret-pass", "admin")
    auth = Authenticator()
    attestation, client = auth.register("challenge-1")
    cred_id, x, y, counter, challenge = pk.verify_registration(
        attestation_object=attestation, client_data=client,
        origin=ORIGIN, rp_id=RP)
    assert challenge == "challenge-1"
    credential = {"id": pk.b64url(cred_id), "x": pk.b64url(x),
                  "y": pk.b64url(y), "counter": counter}
    assert users.add_passkey(path, "ahmad", credential)
    assert not users.add_passkey(path, "ahmad", credential)

    found = users.find_passkey(path, credential["id"])
    assert found[0] == "ahmad" and found[1] == "admin"
    data, client, signature = auth.assert_("challenge-2")
    counter, challenge = pk.verify_assertion(
        credential=found[2], authenticator_data=data, client_data=client,
        signature=signature, origin=ORIGIN, rp_id=RP)
    assert (counter, challenge) == (1, "challenge-2")

    # tampered signature and wrong origin are rejected
    with pytest.raises(ValueError):
        pk.verify_assertion(
            credential=found[2], authenticator_data=data,
            client_data=client, signature=signature[:-2] + b"\x00\x00",
            origin=ORIGIN, rp_id=RP)
    with pytest.raises(ValueError):
        pk.verify_assertion(
            credential=found[2], authenticator_data=data,
            client_data=client, signature=signature,
            origin="https://evil.example", rp_id=RP)
    # counter rollback (cloned key) is rejected
    found[2]["counter"] = 5
    data, client, signature = auth.assert_("challenge-3")
    with pytest.raises(ValueError):
        pk.verify_assertion(
            credential=found[2], authenticator_data=data,
            client_data=client, signature=signature,
            origin=ORIGIN, rp_id=RP)


def test_challenges_are_single_use():
    challenge = pk.new_challenge("login")
    assert pk.take_challenge(challenge, "register") is None
    challenge = pk.new_challenge("login")
    assert pk.take_challenge(challenge, "login") is not None
    assert pk.take_challenge(challenge, "login") is None
