# -*- coding: utf-8 -*-
"""مسارات الصيانة: النوافذ المجدولة أسبوعياً والمحددة بوقت، وتفعيل صيانة جهاز.

خطوة ضمن تفكيك nabd.py (المرحلة 2 في ROADMAP.md). تعتمد على تمرير التبعيات
صراحةً بدل الوصول إلى متغيرات nabd.py العامة.

النطاقات المدعومة في كل المسارات: اسم جهاز، ``group:اسم القسم``،
``kind:نوع الجهاز`` أو ``all`` لكل الأجهزة.
"""
from __future__ import annotations

import re
import time
from datetime import datetime, timedelta

from flask import Blueprint, g, jsonify, request


def _scope_label(scope):
    scope = str(scope or "").strip()
    if scope == "all":
        return "كل الأجهزة"
    if scope.startswith("group:"):
        return "القسم: " + scope[6:].strip()
    if scope.startswith("kind:"):
        return "النوع: " + scope[5:].strip()
    if scope.startswith("device:"):
        return scope[7:].strip()
    return scope


def _epoch(value):
    """يحوّل قيمة وقت إلى epoch ثوانٍ (رقم أو نص ISO محلي)."""
    if value is None or value == "":
        return None
    if isinstance(value, (int, float)):
        try:
            return float(value)
        except (TypeError, ValueError):
            return None
    s = str(value).strip()
    try:
        return float(s)
    except ValueError:
        pass
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def _weekly_window(weekday, start_min, duration_min, now):
    """يحسب نافذة أسبوعية: (الحالة، وقت البداية، وقت النهاية)."""
    weekday = int(weekday) % 7
    start_min = int(start_min) % 1440
    dur = max(5, int(duration_min)) * 60
    dt = datetime.fromtimestamp(now)
    midnight = dt.replace(hour=0, minute=0, second=0, microsecond=0)
    days = (weekday - midnight.weekday()) % 7
    start = (midnight + timedelta(days=days, minutes=start_min)).timestamp()
    end = start + dur
    if now >= end:
        start += 7 * 86400
        end += 7 * 86400
    status = "active" if start <= now < end else "upcoming"
    return status, start, end


def register(app, *, db_exec, guard, as_int, device_get,
             set_maintenance, log_event, log, bump_status, sched_done,
             scope_names, apply_schedules, recompute):
    """يسجّل مسارات الصيانة ويعيد الـ Blueprint.

    device_get(name) -> dict | None : نسخة آمنة من بيانات الجهاز أو None.
    sched_done : قاموس تتبّع النوافذ المجدولة المنفذة (مشترك مع المراقب).
    scope_names(scope) -> list[str] : يحل النطاق إلى أسماء أجهزة.
    apply_schedules() : يفعّل النوافذ التي حان وقتها فوراً.
    recompute(name) : يعيد بناء حالة الصيانة الفعلية لجهاز.
    """
    bp = Blueprint("maintenance", __name__)

    def _schedule_dict(r, now):
        (sid, scope, weekday, start_min, duration_min, enabled,
         starts_at, ends_at, reason, created_at, created_by) = r
        scope = str(scope or "")
        oneoff = starts_at is not None and ends_at is not None
        if oneoff:
            start, end = float(starts_at), float(ends_at)
            if now >= end:
                status = "ended"
            elif now >= start:
                status = "active"
            else:
                status = "upcoming"
            next_start = start if now < end else None
        elif enabled:
            status, start, end = _weekly_window(weekday, start_min, duration_min, now)
            next_start = start
        else:
            status, start, end, next_start = "disabled", None, None, None
        try:
            count = len(scope_names(scope))
        except Exception:
            count = 0
        return {
            "id": sid, "kind": "oneoff" if oneoff else "weekly",
            "scope": scope, "scope_label": _scope_label(scope),
            "weekday": weekday, "start_min": start_min,
            "duration_min": duration_min,
            "starts_at": starts_at, "ends_at": ends_at,
            "reason": reason or "", "enabled": bool(enabled),
            "status": status, "next_start": next_start,
            "device_count": count, "created_at": created_at,
            "created_by": created_by or "",
        }

    @bp.route("/api/maintenance/schedules", methods=["GET", "POST"])
    def api_maint_schedules():
        if request.method == "GET":
            try:
                rows = db_exec(
                    "SELECT id, scope, weekday, start_min, duration_min, enabled, "
                    "starts_at, ends_at, reason, created_at, created_by "
                    "FROM maintenance_schedule ORDER BY id")
            except Exception as e:
                return jsonify({"ok": False, "error": f"تعذر جلب الجدولة: {e}"}), 500
            now = time.time()
            return jsonify({"ok": True, "now": now,
                            "schedules": [_schedule_dict(r, now) for r in rows]})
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
        reason = str(data.get("reason") or "").strip()[:300]
        role = getattr(g, "role", "") or ""
        try:
            db_exec("INSERT INTO maintenance_schedule(scope, weekday, start_min, "
                    "duration_min, enabled, reason, created_at, created_by) "
                    "VALUES (?,?,?,?,1,?,?,?)",
                    (scope, weekday, start_min, duration, reason, time.time(), role))
        except Exception as e:
            return jsonify({"ok": False, "error": f"تعذر حفظ الجدولة: {e}"}), 500
        return jsonify({"ok": True, "scope": scope, "weekday": weekday,
                        "start_min": start_min, "duration_min": duration,
                        "reason": reason})

    @bp.route("/api/maintenance/windows", methods=["POST"])
    def api_maint_window_create():
        blocked = guard()
        if blocked:
            return blocked
        data = request.get_json(silent=True) or {}
        scope = str(data.get("scope") or "").strip()[:200]
        if not scope:
            return jsonify({"ok": False, "error": "اختر جهازاً أو مجموعة"}), 400
        start = _epoch(data.get("starts_at"))
        end = _epoch(data.get("ends_at"))
        if start is None or end is None:
            return jsonify({"ok": False,
                            "error": "حدّد وقت البداية والنهاية"}), 400
        if end <= start:
            return jsonify({"ok": False,
                            "error": "وقت النهاية يجب أن يكون بعد البداية"}), 400
        if end - start > 60 * 24 * 60 * 60:
            return jsonify({"ok": False,
                            "error": "مدة الصيانة طويلة جداً (الحد 60 يوماً)"}), 400
        reason = str(data.get("reason") or "").strip()[:300]
        role = getattr(g, "role", "") or ""
        try:
            db_exec("INSERT INTO maintenance_schedule(scope, weekday, start_min, "
                    "duration_min, enabled, starts_at, ends_at, reason, "
                    "created_at, created_by) VALUES (?,?,?,?,1,?,?,?,?,?)",
                    (scope, None, None, None, start, end, reason, time.time(), role))
            sid = db_exec("SELECT MAX(id) FROM maintenance_schedule")[0][0]
        except Exception as e:
            return jsonify({"ok": False, "error": f"تعذر حفظ النافذة: {e}"}), 500
        # تفعيل فوري إن كانت النافذة تبدأ الآن
        try:
            apply_schedules()
        except Exception as e:
            log(f"تعذر تفعيل النافذة فوراً: {e}")
        return jsonify({"ok": True, "id": sid, "scope": scope,
                        "scope_label": _scope_label(scope),
                        "starts_at": start, "ends_at": end,
                        "reason": reason, "kind": "oneoff"})

    @bp.route("/api/maintenance/schedules/<int:sid>", methods=["DELETE"])
    def api_maint_schedule_delete(sid):
        blocked = guard()
        if blocked:
            return blocked
        now = time.time()
        affected = set()
        try:
            rows = db_exec("SELECT DISTINCT name FROM maintenance_log "
                           "WHERE schedule_id=? AND ended>?", (sid, now))
            affected.update(r[0] for r in rows)
        except Exception:
            pass
        try:
            row = db_exec("SELECT scope FROM maintenance_schedule WHERE id=?", (sid,))
            if row:
                affected.update(scope_names(row[0][0]))
        except Exception:
            pass
        try:
            db_exec("UPDATE maintenance_log SET ended=? "
                    "WHERE schedule_id=? AND ended>?", (now, sid, now))
        except Exception:
            pass
        db_exec("DELETE FROM maintenance_schedule WHERE id=?", (sid,))
        sched_done.pop(f"w{sid}", None)
        sched_done.pop(f"o{sid}", None)
        sched_done.pop(sid, None)
        for name in affected:
            try:
                recompute(name)
            except Exception:
                pass
        bump_status()
        return jsonify({"ok": True, "affected": sorted(affected)})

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
