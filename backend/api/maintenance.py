# -*- coding: utf-8 -*-
"""مسارات الصيانة: النوافذ المجدولة أسبوعياً وتفعيل الصيانة لجهاز.

خطوة ضمن تفكيك nabd.py (المرحلة 2 في ROADMAP.md). تعتمد على تمرير التبعيات
صراحةً بدل الوصول إلى متغيرات nabd.py العامة.
"""
from __future__ import annotations

import re
import time

from flask import Blueprint, jsonify, request


def register(app, *, db_exec, guard, as_int, device_get,
             set_maintenance, log_event, log, bump_status, sched_done):
    """يسجّل مسارات الصيانة ويعيد الـ Blueprint.

    device_get(name) -> dict | None : نسخة آمنة من بيانات الجهاز أو None.
    sched_done : قاموس تتبّع النوافذ المجدولة المنفذة (مشترك مع المراقب).
    """
    bp = Blueprint("maintenance", __name__)

    @bp.route("/api/maintenance/schedules", methods=["GET", "POST"])
    def api_maint_schedules():
        if request.method == "GET":
            try:
                rows = db_exec("SELECT id, scope, weekday, start_min, duration_min, enabled "
                               "FROM maintenance_schedule ORDER BY id")
            except Exception as e:
                return jsonify({"ok": False, "error": f"تعذر جلب الجدولة: {e}"}), 500
            return jsonify({"ok": True, "now": time.time(), "schedules": [
                {"id": r[0], "scope": r[1], "weekday": r[2], "start_min": r[3],
                 "duration_min": r[4], "enabled": bool(r[5])} for r in rows]})
        blocked = guard()
        if blocked:
            return blocked
        data = request.get_json(silent=True) or {}
        scope = str(data.get("scope") or "").strip()[:200]
        if not scope:
            return jsonify({"ok": False, "error": "اختر جهازاً أو مجموعة"}), 400
        weekday = as_int(data.get("weekday", 0), 0, 0)
        if weekday > 6:
            return jsonify({"ok": False, "error": "يوم غير صالح (0-6)"}), 400
        m = re.fullmatch(r"(\d{1,2}):(\d{2})", str(data.get("start") or "02:00"))
        if not m:
            return jsonify({"ok": False, "error": "وقت البداية غير صالح (HH:MM)"}), 400
        start_min = min(23, int(m.group(1))) * 60 + min(59, int(m.group(2)))
        duration = min(1440, as_int(data.get("duration_min", 60), 60, 5))
        db_exec("INSERT INTO maintenance_schedule(scope, weekday, start_min, duration_min, "
                "enabled) VALUES (?,?,?,?,1)", (scope, weekday, start_min, duration))
        return jsonify({"ok": True, "scope": scope, "weekday": weekday,
                        "start_min": start_min, "duration_min": duration})

    @bp.route("/api/maintenance/schedules/<int:sid>", methods=["DELETE"])
    def api_maint_schedule_delete(sid):
        blocked = guard()
        if blocked:
            return blocked
        db_exec("DELETE FROM maintenance_schedule WHERE id=?", (sid,))
        sched_done.pop(sid, None)
        return jsonify({"ok": True})

    @bp.route("/api/devices/<name>/maintenance", methods=["POST"])
    def api_device_maintenance(name):
        blocked = guard()
        if blocked:
            return blocked
        dev = device_get(name)
        if not dev:
            return jsonify({"ok": False, "error": "لم أجد الجهاز"}), 404
        data = request.get_json(silent=True) or {}
        minutes = as_int(data.get("minutes", 0), 0, 0)
        until = set_maintenance(name, minutes)
        log_event(time.time(), name, dev.get("ip", "-"),
                  "maintenance_on" if minutes else "maintenance_off")
        log(f"وضع الصيانة لجهاز {name}: " +
            ("مفعّل " + str(minutes) + " دقيقة" if minutes else "متوقف"))
        bump_status()
        return jsonify({"ok": True, "name": name, "until": until,
                        "active": until > time.time()})

    app.register_blueprint(bp)
    return bp
