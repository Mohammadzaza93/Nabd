# -*- coding: utf-8 -*-
"""مسارات الدخول والخروج والتحقق بخطوتين (auth) — انتقلت من nabd.py (Batch B).

التبعيات الثابتة تُحقن بأسمائها، والقيم المتغيّرة وقت التشغيل (DASH_PW,
VIEWER_PW، OPERATOR_PW، MFA_SECRET) تُمرر كدوال GET تُقرأ عند كل طلب.
"""
from __future__ import annotations

import base64
import os
import secrets
import threading
import time
from collections import deque
from urllib.parse import quote

from flask import Blueprint, Response, g, jsonify, redirect, request

from backend.config import _normalize_config
from backend.core import auth
from web.pages import LOGIN_PAGE, MARKETING_PAGE
from license import verify_license


def _license_public_key():
    """المفتاح العام للترخيص من متغير بيئة أو من ملف (أسهل مع PEM متعدد الأسطر)."""
    inline = os.environ.get("NABD_LICENSE_PUBLIC_KEY", "").strip()
    if inline:
        return inline
    path = os.environ.get("NABD_LICENSE_PUBLIC_KEY_FILE", "").strip()
    if path:
        try:
            with open(path, encoding="utf-8") as fh:
                return fh.read().strip()
        except OSError:
            return ""
    return ""


def register(app, *, AUTH_FAILS, AUTH_FAIL_LOCK, SESSIONS, MFA_PENDING,
             CFG, CFG_LOCK, _audit_login, _blocked_reply, _record_failure,
             _session_cookie, _csrf_cookie, _write_guard, totp_verify,
             apply_runtime_config, save_config_file, migrate_password,
             get_dash_pw, get_viewer_pw, get_operator_pw, get_mfa_secret, log=None):
    """سجّل مسارات المصادقة ويعيد الـ Blueprint."""
    bp = Blueprint("auth", __name__)

    # تخمين رمز MFA بعد الدخول (6 أرقام): حد لكل عنوان بنفس نمط حظر الدخول.
    MFA_MAX_FAILS = 5
    MFA_FAIL_WINDOW = 300
    MFA_BLOCK_SECONDS = 300
    mfa_fails = {}
    mfa_fail_lock = threading.Lock()

    def _mfa_blocked(ip):
        now = time.time()
        with mfa_fail_lock:
            rec = mfa_fails.get(ip)
            if rec and rec["until"] > now:
                retry = max(1, int(rec["until"] - now) + 1)
                return (jsonify({"ok": False, "error": "محاولات كثيرة — حاول لاحقاً"}),
                        429, {"Retry-After": str(retry)})
        return None

    def _mfa_failed(ip):
        now = time.time()
        with mfa_fail_lock:
            rec = mfa_fails.setdefault(ip, {"times": deque(), "until": 0.0})
            times = rec["times"]
            times.append(now)
            while times and now - times[0] > MFA_FAIL_WINDOW:
                times.popleft()
            if len(times) >= MFA_MAX_FAILS:
                rec["until"] = now + MFA_BLOCK_SECONDS
                times.clear()
                return (jsonify({"ok": False, "error": "محاولات كثيرة — حاول لاحقاً"}),
                        429, {"Retry-After": str(MFA_BLOCK_SECONDS)})
        return None

    def _mfa_ok(ip):
        with mfa_fail_lock:
            mfa_fails.pop(ip, None)

    @bp.route("/login")
    def login_page():
        if not get_dash_pw():
            return redirect("/")
        return Response(LOGIN_PAGE)

    @bp.route("/welcome")
    def welcome_page():
        """صفحة تعريف عامة يمكن مشاركتها مع العملاء قبل تسجيل الدخول."""
        return Response(MARKETING_PAGE, mimetype="text/html")

    @bp.route("/api/license/status")
    def license_status():
        """Return non-sensitive license metadata for the authenticated settings UI."""
        if getattr(g, "role", None) != auth.ADMIN:
            return jsonify({"ok": False, "error": "تتطلب حالة الترخيص صلاحية المدير"}), 403
        token = os.environ.get("NABD_LICENSE_TOKEN", "").strip()
        public_key = _license_public_key()
        if not token or not public_key:
            return jsonify({"ok": True, "configured": False, "valid": False,
                            "reason": "license_not_configured"})
        result = verify_license(token, public_key)
        payload = result.payload or {}
        return jsonify({
            "ok": True, "configured": True, "valid": result.valid,
            "reason": result.reason, "license_id": payload.get("license_id"),
            "customer": payload.get("customer"), "plan": payload.get("plan"),
            "expires_at": payload.get("expires_at"),
            "device_limit": payload.get("device_limit"),
            "features": payload.get("features") or [],
        })


    @bp.route("/api/login", methods=["POST"])
    def api_login():
        guard = _write_guard()
        if guard:
            return guard
        ip = request.remote_addr or "-"
        blocked = _blocked_reply(ip)
        if blocked:
            _audit_login(ip, "login_blocked", "محاولة دخول أثناء الحظر المؤقت")
            return blocked
        data = request.get_json(silent=True)
        password = str(data.get("password") or "") if isinstance(data, dict) else ""
        role = auth.role_for(password, get_dash_pw(), get_viewer_pw(), get_operator_pw())
        if not role:
            _audit_login(ip, "login_failed", "كلمة مرور خاطئة")
            return _record_failure(ip) or (jsonify({"ok": False, "error": "كلمة المرور خاطئة"}), 401)
        if get_mfa_secret():
            code = str(data.get("code") or "") if isinstance(data, dict) else ""
            if not code:
                return jsonify({"ok": False, "mfa_required": True,
                                "error": "أدخل رمز التحقق من تطبيق المصادقة"}), 401
            if not totp_verify(get_mfa_secret(), code):
                _audit_login(ip, "login_failed", "رمز تحقق MFA خاطئ")
                return _record_failure(ip) or (jsonify({"ok": False, "mfa_required": True,
                                                        "error": "رمز التحقق خاطئ"}), 401)
        with AUTH_FAIL_LOCK:
            AUTH_FAILS.pop(ip, None)
        # ترحيل كلمة المرور القديمة (نص صريح) إلى تجزئة بعد أول دخول ناجح.
        # لا يوقف الدخول إن فشل الترحيل.
        try:
            migrate_password(role, password)
        except Exception as e:
            if log:
                log(f"تعذر ترحيل كلمة مرور {role} بعد الدخول: {e}")
        resp = jsonify({"ok": True, "role": role})
        resp.set_cookie(_session_cookie(), SESSIONS.create(role), max_age=auth.SESSION_SECONDS,
                        httponly=True, samesite="Strict", secure=request.is_secure)
        resp.set_cookie(_csrf_cookie(), secrets.token_urlsafe(32), max_age=auth.SESSION_SECONDS,
                        httponly=False, samesite="Strict", secure=request.is_secure, path="/")
        return resp


    @bp.route("/api/logout", methods=["POST"])
    def api_logout():
        guard = _write_guard()
        if guard:
            return guard
        SESSIONS.drop(request.cookies.get(_session_cookie()))
        resp = jsonify({"ok": True})
        resp.delete_cookie(_session_cookie())
        resp.delete_cookie(_csrf_cookie(), path="/")
        return resp

    @bp.route("/api/mfa/status")
    def api_mfa_status():
        return jsonify({"ok": True, "enabled": bool(get_mfa_secret()),
                        "pending": bool(MFA_PENDING.get("secret"))})


    @bp.route("/api/mfa/enroll", methods=["POST"])
    def api_mfa_enroll():
        guard = _write_guard()
        if guard:
            return guard
        if get_mfa_secret():
            return jsonify({"ok": False, "error": "التحقق بخطوتين مفعّل مسبقاً — أوقفه أولاً"}), 409
        secret = base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")
        MFA_PENDING.clear()
        MFA_PENDING.update({"secret": secret, "at": time.time()})
        otpauth = ("otpauth://totp/" + quote("Nabd:admin") + "?secret=" + secret +
                   "&issuer=Nabd&digits=6&period=30")
        return jsonify({"ok": True, "secret": secret, "otpauth": otpauth,
                        "note": "أضف المفتاح إلى تطبيق المصادقة ثم أدخل الرمز للتأكيد"})


    @bp.route("/api/mfa/verify", methods=["POST"])
    def api_mfa_verify():
        guard = _write_guard()
        if guard:
            return guard
        ip = request.remote_addr or "-"
        blocked = _mfa_blocked(ip)
        if blocked:
            _audit_login(ip, "mfa_blocked", "محاولة رمز تحقق أثناء الحظر المؤقت")
            return blocked
        pending = MFA_PENDING.get("secret")
        if not pending:
            return jsonify({"ok": False, "error": "لا يوجد تفعيل قيد الانتظار"}), 400
        if time.time() - MFA_PENDING.get("at", 0) > 600:
            MFA_PENDING.clear()
            return jsonify({"ok": False, "error": "انتهت صلاحية التفعيل — أعد المحاولة"}), 400
        data = request.get_json(silent=True) or {}
        if not totp_verify(pending, data.get("code")):
            _audit_login(ip, "mfa_failed", "رمز تحقق خاطئ عند التفعيل")
            return _mfa_failed(ip) or (jsonify({"ok": False, "error": "رمز التحقق خاطئ"}), 401)
        _mfa_ok(ip)
        with CFG_LOCK:
            cfg = _normalize_config(CFG)
            cfg["dashboard"]["mfa_secret"] = pending
        save_config_file(cfg)
        apply_runtime_config(cfg)
        MFA_PENDING.clear()
        return jsonify({"ok": True, "enabled": True})


    @bp.route("/api/mfa/disable", methods=["POST"])
    def api_mfa_disable():
        guard = _write_guard()
        if guard:
            return guard
        ip = request.remote_addr or "-"
        blocked = _mfa_blocked(ip)
        if blocked:
            _audit_login(ip, "mfa_blocked", "محاولة رمز تحقق أثناء الحظر المؤقت")
            return blocked
        if not get_mfa_secret():
            return jsonify({"ok": True, "enabled": False})
        data = request.get_json(silent=True) or {}
        if not totp_verify(get_mfa_secret(), data.get("code")):
            _audit_login(ip, "mfa_failed", "رمز تحقق خاطئ عند الإيقاف")
            return _mfa_failed(ip) or (jsonify({"ok": False, "error": "رمز التحقق خاطئ"}), 401)
        _mfa_ok(ip)
        with CFG_LOCK:
            cfg = _normalize_config(CFG)
            cfg["dashboard"]["mfa_secret"] = ""
        save_config_file(cfg)
        apply_runtime_config(cfg)
        return jsonify({"ok": True, "enabled": False})

    app.register_blueprint(bp)
    return bp
