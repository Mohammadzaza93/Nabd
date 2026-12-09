# -*- coding: utf-8 -*-
"""مسارات إدارة devices (إضافة/تعديل/حذف).

خطوة ضمن تفكيك nabd.py (المرحلة 2). تستقبل جميع الدوال (add_device، update_device،
delete_device) كتبعياتirak injected بدلاً من الاستدعاء المباشر للمتغيرات العالمية.
"""
from __future__ import annotations

import re

from flask import Blueprint, jsonify, request

from backend.core.auth import ADMIN  # placeholder for guard pattern


def register(app, *, db_exec, add_device, delete_device, update_device,
             write_guard, log_event, log, bump_status, lock=None, devs=None):
    """يسجّل مسارات إدارة devices ويعيد الـ Blueprint.

    add_device(json) -> dict: يضيف Device ويعيد بياناته.
    delete_device(name) -> bool: يحذف Device ويعيد True عند النجاح.
    update_device(old_name, json) -> dict: يعدل Device ويعيد بياناته.
    """
    bp = Blueprint("devices", __name__)

    @bp.route("/api/devices", methods=["GET"])
    def api_list_devices():
        blocked = write_guard()
        if blocked:
            return blocked
        if lock is None or devs is None:
            return jsonify({"ok": False, "error": "Lock/devices not injected"}), 500
        with lock:
            items = [dict(d) for d in devs.values()]
        # Remove snmp_community from the response (kept in CSV only)
        for d in items:
            d.pop("snmp_community", None)
        return jsonify({"ok": True, "devices": items})

    @bp.route("/api/devices", methods=["POST"])
    def api_add_device():
        blocked = write_guard()
        if blocked:
            return blocked
        try:
            row = add_device(request.get_json(silent=True) or {})
        except ValueError as e:
            return jsonify({"ok": False, "error": str(e)}), 400
        except Exception as e:
            log(f"خطأ في إضافة Device: {e}")
            return jsonify({"ok": False, "error": "تعذر حفظ الجهاز"}), 500
        log(f"أُضيف Device من اللوحة: {row['name']} ({row['ip']})")
        bump_status()
        return jsonify({"ok": True, "device": row})

    @bp.route("/api/devices/<name>", methods=["PUT", "DELETE"])
    def api_change_device(name):
        blocked = write_guard()
        if blocked:
            return blocked
        try:
            if request.method == "DELETE":
                deleted = delete_device(name)
                if not deleted:
                    return jsonify({"ok": False, "error": "لم أجد الجهاز"}), 404
                log(f"حُذف Device من اللوحة: {name}")
                bump_status()
                return jsonify({"ok": True})
            row = update_device(name, request.get_json(silent=True) or {})
        except ValueError as e:
            return jsonify({"ok": False, "error": str(e)}), 400
        except Exception as e:
            log(f"خطأ في تعديل Device: {e}")
            return jsonify({"ok": False, "error": "تعذر حفظ التعديل"}), 500
        # إزالة حقل snmp_community من الرد (يُحتفظ به في CSV وحده)
        row = {k: v for k, v in row.items() if k != "snmp_community"}
        log(f"عُدّل Device من اللوحة: {name} → {row['name']} ({row['ip']})")
        bump_status()
        return jsonify({"ok": True, "device": row})

    app.register_blueprint(bp)
    return bp
