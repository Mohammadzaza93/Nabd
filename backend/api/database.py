# -*- coding: utf-8 -*-
"""مسارات قاعدة البيانات والنسخ الاحتياطي.

خطوة ضمن تفكيك nabd.py (المرحلة 2). يتلقى الـBlueprint مدير قاعدة البيانات
ودوال الإعدادات عبر الحقن بدل الوصول إلى `DBM` أو `CFG` العامّين مباشرة.
"""
from __future__ import annotations

import os
import re
import threading
import time

from flask import Blueprint, g, jsonify, request, send_file

from backend.core import auth

_BACKUP_NAME = re.compile(r"^nabd-\d{8}-\d{6}-[a-z0-9_-]+\.(db|sql)\.gz$")


def register(app, *, dbm, version, guard, as_int, config_snapshot,
             normalize_config, save_and_apply, log_event, log):
    """يسجّل مسارات /api/db/* ويعيد الـ Blueprint.

    config_snapshot() -> dict : نسخة عميقة من الإعدادات تحت قفلها.
    save_and_apply(cfg) : يحفظ الإعدادات ويطبّقها في الذاكرة (قد يرفع استثناء).
    """
    bp = Blueprint("database", __name__)

    @bp.route("/api/db/status")
    def api_db_status():
        dbcfg = config_snapshot().get("database") or {}
        pgc = dict(dbcfg.get("postgres") or {})
        pgc.pop("password", None)  # لا تُرسل كلمة المرور إلى المتصفح
        return jsonify({"ok": True, "db": dbm.status(), "version": version,
                        "settings": {"driver": dbcfg.get("driver") or "sqlite",
                                     "postgres": pgc,
                                     "backup": dbcfg.get("backup") or {}}})

    @bp.route("/api/db/health")
    def api_db_health():
        """تقرير صحة قاعدة البيانات: زمن الاستجابة، التجمع، النسخ والتوصيات."""
        return jsonify({"ok": True, "health": dbm.health_report(), "version": version})

    @bp.route("/api/db/backups")
    def api_db_backups():
        return jsonify({"ok": True, "dir": dbm.backup_dir,
                        "settings": dict(dbm.backup_cfg),
                        "backups": dbm.list_backups()})

    @bp.route("/api/db/backup", methods=["POST"])
    def api_db_backup_now():
        blocked = guard()
        if blocked:
            return blocked
        try:
            r = dbm.create_backup("manual")
            log_event(time.time(), "قاعدة البيانات", "", "backup")
            return jsonify(r)
        except Exception as e:
            return jsonify({"ok": False, "error": str(e)[:300]}), 500

    @bp.route("/api/db/external-sync", methods=["POST"])
    def api_db_external_sync():
        blocked = guard()
        if blocked:
            return blocked
        return jsonify(dbm.sync_external())

    @bp.route("/api/db/restore-test", methods=["POST"])
    def api_db_restore_test():
        blocked = guard()
        if blocked:
            return blocked
        data = request.get_json(silent=True) or {}
        return jsonify(dbm.restore_test(data.get("name")))

    @bp.route("/api/db/settings", methods=["POST"])
    def api_db_settings():
        blocked = guard()
        if blocked:
            return blocked
        data = request.get_json(silent=True) or {}
        cfg = config_snapshot()
        dbc = cfg.get("database") or {}
        old_driver = str(dbc.get("driver") or "sqlite")
        if "driver" in data:
            dbc["driver"] = str(data.get("driver") or "sqlite")
        pg = dbc.get("postgres") or {}
        pg_in = data.get("postgres") or {}
        for k in ("host", "dbname", "user", "password", "sslmode", "bin_dir",
                  "data_dir", "log_file"):
            if k in pg_in:
                pg[k] = str(pg_in.get(k) or "")
        if "port" in pg_in:
            pg["port"] = as_int(pg_in.get("port"), 5432, 1)
        if "watchdog" in pg_in:
            wdv = pg_in.get("watchdog")
            pg["watchdog"] = (bool(wdv.get("enabled", True)) if isinstance(wdv, dict)
                              else bool(wdv))
        if "watchdog_seconds" in pg_in:
            pg["watchdog_seconds"] = as_int(pg_in.get("watchdog_seconds"), 15, 5)
        if "pool_size" in pg_in:
            pg["pool_size"] = as_int(pg_in.get("pool_size"), 8, 1)
        dbc["postgres"] = pg
        bk = dbc.get("backup") or {}
        bk_in = data.get("backup") or {}
        if "enabled" in bk_in:
            bk["enabled"] = bool(bk_in.get("enabled"))
        for k in ("interval_hours", "keep_daily", "keep_weekly", "keep_monthly"):
            if k in bk_in:
                bk[k] = as_int(bk_in.get(k), bk.get(k, 1),
                               1 if k == "interval_hours" else 0)
        if "dir" in bk_in:
            bk["dir"] = str(bk_in.get("dir") or "backups")
        if "external" in bk_in:
            bk["external"] = str(bk_in.get("external") or "")
        if "external_keep" in bk_in:
            bk["external_keep"] = as_int(bk_in.get("external_keep"), 30, 0)
        dbc["backup"] = bk
        cfg["database"] = dbc
        try:
            save_and_apply(cfg)
        except Exception as e:
            return jsonify({"ok": False, "error": str(e)[:300]}), 500
        new_driver = str(normalize_config(cfg)["database"]["driver"])
        return jsonify({"ok": True, "restart_required": new_driver != old_driver,
                        "db": dbm.status()})

    def _watchdog_async():
        try:
            dbm.ensure_postgres(force=True)
            if dbm.ensure_schema():
                log("تم التحقق من مخطط قاعدة البيانات بعد فحص المراقب.")
        except Exception as e:
            log(f"مراقب قاعدة البيانات: {e}")

    @bp.route("/api/db/watchdog", methods=["POST"])
    def api_db_watchdog():
        """فحص يدوي غير متزامن: يعيد تشغيل PostgreSQL إذا كان متوقفاً."""
        blocked = guard()
        if blocked:
            return blocked
        driver = str((config_snapshot().get("database") or {}).get("driver") or "sqlite")
        if driver not in ("postgres", "postgresql", "pg"):
            return jsonify({"ok": False, "error": "المراقبة متاحة مع PostgreSQL فقط"}), 400
        if not dbm.watchdog["enabled"]:
            return jsonify({"ok": False,
                            "error": "المراقبة التلقائية متوقفة من الإعدادات"}), 400
        threading.Thread(target=_watchdog_async, daemon=True,
                         name="db-watchdog-manual").start()
        return jsonify({"ok": True, "started": True, "status": dbm.watchdog_status()})

    @bp.route("/api/db/migrate", methods=["POST"])
    def api_db_migrate():
        blocked = guard()
        if blocked:
            return blocked
        r = dbm.migrate_from_sqlite()
        return jsonify(r), (200 if r.get("ok") else 400)

    @bp.route("/api/db/backups/<name>/download")
    def api_db_backup_download(name):
        blocked = guard()
        if blocked:
            return blocked
        if getattr(g, "role", None) != auth.ADMIN:
            return jsonify({"ok": False, "error": "صلاحية المدير مطلوبة"}), 403
        if not _BACKUP_NAME.match(name or ""):
            return jsonify({"ok": False, "error": "اسم نسخة غير صالح"}), 400
        path = os.path.join(dbm.backup_dir, name)
        if not os.path.isfile(path):
            return jsonify({"ok": False, "error": "النسخة غير موجودة"}), 404
        return send_file(path, as_attachment=True, download_name=name,
                         mimetype="application/gzip")

    @bp.route("/api/db/backups/<name>", methods=["DELETE"])
    def api_db_backup_delete(name):
        blocked = guard()
        if blocked:
            return blocked
        if dbm.delete_backup(name):
            return jsonify({"ok": True})
        return jsonify({"ok": False, "error": "النسخة غير موجودة"}), 404

    @bp.route("/api/db/backups/<name>/restore", methods=["POST"])
    def api_db_backup_restore(name):
        blocked = guard()
        if blocked:
            return blocked
        try:
            r = dbm.restore(name)
            log_event(time.time(), "قاعدة البيانات", "", "restore")
            return jsonify(r)
        except Exception as e:
            return jsonify({"ok": False, "error": str(e)[:300]}), 500

    app.register_blueprint(bp)
    return bp
