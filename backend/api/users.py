# -*- coding: utf-8 -*-
"""إدارة حسابات المستخدمين (للمدير فقط عبر صلاحيات RBAC)."""
from __future__ import annotations

from flask import Blueprint, g, jsonify, request

from backend.services import users as users_service


def register(app, *, _write_guard, users_path):
    bp = Blueprint("users", __name__)

    @bp.route("/api/users")
    def api_users_list():
        return jsonify({"users": users_service.list_users(users_path),
                        "me": getattr(g, "user", None)})

    @bp.route("/api/users", methods=["POST"])
    def api_users_create():
        guard = _write_guard()
        if guard:
            return guard
        data = request.get_json(silent=True) or {}
        try:
            user = users_service.create_user(
                users_path, data.get("username"), data.get("password"),
                data.get("role"))
        except ValueError as e:
            return jsonify({"ok": False, "error": str(e)}), 400
        return jsonify({"ok": True, **user})

    @bp.route("/api/users/<username>", methods=["DELETE"])
    def api_users_delete(username):
        guard = _write_guard()
        if guard:
            return guard
        if username == getattr(g, "user", None):
            return jsonify({"ok": False,
                            "error": "لا يمكنك حذف حسابك الحالي"}), 400
        if not users_service.delete_user(users_path, username):
            return jsonify({"ok": False, "error": "المستخدم غير موجود"}), 404
        return jsonify({"ok": True})

    app.register_blueprint(bp)
    return bp
