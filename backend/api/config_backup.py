# -*- coding: utf-8 -*-
"""نسخ احتياطية لإعدادات أجهزة الشبكة (Config Backup) مع diff."""
from __future__ import annotations

from flask import Blueprint, jsonify, request, send_file


def register(app, *, guard, run_backup, list_backups, get_diff, get_file, status_get):
    bp = Blueprint("config_backup", __name__)

    def _admin_only():
        # defense in depth; global auth/prefix should already enforce admin
        try:
            from flask import g
            role = getattr(g, 'role', None)
            if role != 'admin':
                return jsonify({"ok": False, "error": "صلاحية المدير مطلوبة"}), 403
        except Exception:
            return jsonify({"ok": False, "error": "صلاحية المدير مطلوبة"}), 403
        return None

    @bp.route("/api/config-backups/status")
    def api_config_backup_status():
        blocked = _admin_only()
        if blocked:
            return blocked
        return jsonify(status_get())

    @bp.route("/api/config-backups")
    def api_config_backups():
        blocked = _admin_only()
        if blocked:
            return blocked
        name = str(request.args.get("name") or "").strip()
        return jsonify({"ok": True, "items": list_backups(name or None)})

    @bp.route("/api/config-backups/run", methods=["POST"])
    def api_config_backup_run():
        blocked = _admin_only()
        if blocked:
            return blocked
        blocked = guard()
        if blocked:
            return blocked
        data = request.get_json(silent=True) or {}
        name = str(data.get("name") or "").strip() or None
        res = run_backup(name=name, force=True)
        code = 200 if res.get("ok") else 500
        return jsonify(res), code

    @bp.route("/api/config-backups/diff")
    def api_config_backup_diff():
        blocked = _admin_only()
        if blocked:
            return blocked
        name = str(request.args.get("name") or "").strip()
        a = str(request.args.get("a") or "").strip()
        b = str(request.args.get("b") or "").strip()
        if not name or not a or not b:
            return jsonify({"ok": False, "error": "name و a و b مطلوبة"}), 400
        return jsonify(get_diff(name, a, b))

    @bp.route("/api/config-backups/download")
    def api_config_backup_download():
        blocked = _admin_only()
        if blocked:
            return blocked
        name = str(request.args.get("name") or "").strip()
        fname = str(request.args.get("file") or "").strip()
        if not name or not fname:
            return jsonify({"ok": False, "error": "name و file مطلوبة"}), 400
        path = get_file(name, fname)
        if not path:
            return jsonify({"ok": False, "error": "الملف غير موجود"}), 404
        return send_file(path, as_attachment=True, download_name=f"{name}-{fname}")

    app.register_blueprint(bp)
    return bp
