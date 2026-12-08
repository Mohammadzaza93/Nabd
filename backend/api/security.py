# -*- coding: utf-8 -*-
"""مسارات الأمان: سجل التدقيق ورموز API.

أول خطوة عملية في تفكيك nabd.py (انظر ROADMAP.md): تُسجَّل كـ Blueprint عبر
register(app, deps) مع تمرير التبعيات صراحةً بدل الاعتماد على متغيرات عامة.
"""
from __future__ import annotations

import hashlib
import secrets
import time

from flask import Blueprint, g, jsonify, request


def register(app, db_exec, auth, write_guard, ranges, log, on_token_change=None):
    """يسجّل مسارات الأمان على التطبيق ويعيد الـ Blueprint."""
    bp = Blueprint("security", __name__)

    @bp.route("/api/audit")
    def api_audit():
        """سجل التدقيق: من غيّر ماذا ومتى (للمدير فقط)."""
        if g.role != auth.ADMIN:
            return jsonify({"ok": False, "error": "سجل التدقيق للمدير فقط"}), 403
        rng = str(request.args.get("range") or "7d").strip()
        q = str(request.args.get("q") or "").strip()[:120]
        limit = max(1, min(1000, request.args.get("limit", 300, type=int) or 300))
        clauses, args = [], []
        if rng != "all" and rng in ranges:
            clauses.append("ts>=?")
            args.append(time.time() - ranges[rng])
        if q:
            clauses.append("(action LIKE ? OR target LIKE ? OR details LIKE ? "
                           "OR ip LIKE ? OR role LIKE ?)")
            args.extend(["%" + q + "%"] * 5)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        try:
            rows = db_exec("SELECT ts, role, ip, action, target, details FROM audit_log" +
                           where + " ORDER BY ts DESC LIMIT ?", tuple(args) + (limit,))
            total = db_exec("SELECT COUNT(*) FROM audit_log" + where, tuple(args))
        except Exception as e:
            log(f"تعذر جلب سجل التدقيق: {e}")
            return jsonify({"ok": False, "error": "تعذر جلب سجل التدقيق"}), 500
        return jsonify({
            "ok": True, "now": time.time(), "range": rng, "q": q,
            "total": int((total[0][0] if total else 0) or 0),
            "entries": [{"ts": r[0], "role": r[1] or "", "ip": r[2] or "",
                         "action": r[3] or "", "target": r[4] or "",
                         "details": r[5] or ""} for r in rows],
        })

    @bp.route("/api/tokens", methods=["GET", "POST"])
    def api_tokens():
        """رموز API للتكاملات بدل مشاركة كلمة مرور اللوحة (للمدير فقط)."""
        if request.method == "GET":
            try:
                rows = db_exec("SELECT name, role, created_at, last_used, expires "
                               "FROM api_tokens ORDER BY created_at DESC")
            except Exception as e:
                return jsonify({"ok": False, "error": f"تعذر جلب الرموز: {e}"}), 500
            return jsonify({"ok": True, "now": time.time(),
                            "tokens": [{"name": r[0], "role": r[1], "created_at": r[2],
                                        "last_used": r[3], "expires": r[4]} for r in rows]})
        guard = write_guard()
        if guard:
            return guard
        data = request.get_json(silent=True) or {}
        name = str(data.get("name") or "").strip()[:64]
        role = str(data.get("role") or auth.VIEWER).strip().lower()
        days = data.get("days", 90)
        try:
            days = max(0, int(days))
        except (TypeError, ValueError):
            days = 90
        if not name:
            return jsonify({"ok": False, "error": "اسم الرمز مطلوب"}), 400
        if role not in (auth.ADMIN, auth.OPERATOR, auth.VIEWER):
            return jsonify({"ok": False, "error": "دور غير صالح (admin/operator/viewer)"}), 400
        if db_exec("SELECT name FROM api_tokens WHERE name=?", (name,)):
            return jsonify({"ok": False, "error": "اسم الرمز مستخدم مسبقاً"}), 409
        token = "nabd_" + secrets.token_urlsafe(32)
        digest = hashlib.sha256(token.encode("utf-8", "replace")).hexdigest()
        expires = time.time() + days * 86400 if days else None
        db_exec("INSERT INTO api_tokens(token_hash,name,role,created_at,last_used,expires) "
                "VALUES (?,?,?,?,?,?)", (digest, name, role, time.time(), None, expires))
        return jsonify({"ok": True, "name": name, "role": role, "expires": expires,
                        "token": token,
                        "note": "انسخ الرمز الآن — لن يظهر مرة أخرى"})

    @bp.route("/api/tokens/<name>", methods=["DELETE"])
    def api_token_delete(name):
        guard = write_guard()
        if guard:
            return guard
        deleted = db_exec("DELETE FROM api_tokens WHERE name=?", (name,))
        if on_token_change:
            on_token_change()   # يمسح ذاكرة الرموز المؤقتة
        return jsonify({"ok": True, "deleted": deleted})

    app.register_blueprint(bp)
    return bp
