# -*- coding: utf-8 -*-
"""مسارات مفاتيح المرور: تسجيل للحساب الحالي ودخول بلا كلمة مرور."""
from __future__ import annotations

import secrets
import time
from urllib.parse import urlparse

from flask import Blueprint, g, jsonify, request

from backend.core import auth
from backend.services import passkeys as pk
from backend.services import users as users_service


def _rp_id():
    return urlparse(request.host_url).hostname or "localhost"


def _origin():
    return request.host_url.rstrip("/")


def register(app, *, _write_guard, users_path, SESSIONS,
             _session_cookie, _csrf_cookie):
    bp = Blueprint("passkeys", __name__)

    @bp.route("/api/passkeys/register/options", methods=["POST"])
    def register_options():
        guard = _write_guard()
        if guard:
            return guard
        username = getattr(g, "user", None)
        if not username:
            return jsonify({"ok": False, "error":
                            "سجّل الدخول بحساب باسم مستخدم أولاً"}), 400
        return jsonify({
            "challenge": pk.new_challenge("register", username),
            "rp": {"id": _rp_id(), "name": "Nabd"},
            "user": {"id": pk.b64url(username.encode()),
                     "name": username, "displayName": username},
            "pubKeyCredParams": [{"type": "public-key", "alg": -7}],
            "authenticatorSelection": {
                "residentKey": "preferred", "userVerification": "preferred"},
            "attestation": "none", "timeout": 120000,
        })

    @bp.route("/api/passkeys/register/verify", methods=["POST"])
    def register_verify():
        guard = _write_guard()
        if guard:
            return guard
        username = getattr(g, "user", None)
        data = request.get_json(silent=True) or {}
        try:
            cred_id, x, y, counter, challenge = pk.verify_registration(
                attestation_object=pk.unb64url(data.get("attestationObject")),
                client_data=pk.unb64url(data.get("clientDataJSON")),
                origin=_origin(), rp_id=_rp_id())
        except Exception as e:
            return jsonify({"ok": False, "error": str(e)}), 400
        rec = pk.take_challenge(challenge, "register")
        if not rec or rec["username"] != username:
            return jsonify({"ok": False, "error": "تحدي منتهٍ أو غير مطابق"}), 400
        credential = {"id": pk.b64url(cred_id), "x": pk.b64url(x),
                      "y": pk.b64url(y), "counter": counter,
                      "created": int(time.time())}
        if not users_service.add_passkey(users_path, username, credential):
            return jsonify({"ok": False,
                            "error": "المفتاح مسجل مسبقاً"}), 400
        return jsonify({"ok": True})

    @bp.route("/api/passkeys/login/options", methods=["POST"])
    def login_options():
        guard = _write_guard()
        if guard:
            return guard
        return jsonify({
            "challenge": pk.new_challenge("login"),
            "rpId": _rp_id(), "allowCredentials": [],
            "userVerification": "preferred", "timeout": 120000,
        })

    @bp.route("/api/passkeys/login/verify", methods=["POST"])
    def login_verify():
        guard = _write_guard()
        if guard:
            return guard
        data = request.get_json(silent=True) or {}
        found = users_service.find_passkey(users_path, data.get("id") or "")
        if not found:
            return jsonify({"ok": False,
                            "error": "مفتاح المرور غير معروف"}), 401
        username, role, credential = found
        try:
            counter, challenge = pk.verify_assertion(
                credential=credential,
                authenticator_data=pk.unb64url(data.get("authenticatorData")),
                client_data=pk.unb64url(data.get("clientDataJSON")),
                signature=pk.unb64url(data.get("signature")),
                origin=_origin(), rp_id=_rp_id())
        except Exception as e:
            return jsonify({"ok": False, "error": str(e)}), 401
        if not pk.take_challenge(challenge, "login"):
            return jsonify({"ok": False, "error": "تحدي منتهٍ أو غير مطابق"}), 401
        users_service.update_passkey_counter(
            users_path, username, credential["id"], counter)
        resp = jsonify({"ok": True, "role": role, "user": username})
        resp.set_cookie(_session_cookie(),
                        SESSIONS.create(role, username),
                        max_age=auth.SESSION_SECONDS, httponly=True,
                        samesite="Strict", secure=request.is_secure)
        resp.set_cookie(_csrf_cookie(), secrets.token_urlsafe(32),
                        max_age=auth.SESSION_SECONDS, httponly=False,
                        samesite="Strict", secure=request.is_secure, path="/")
        return resp

    app.register_blueprint(bp)
    return bp
