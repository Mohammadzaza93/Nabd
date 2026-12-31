# -*- coding: utf-8 -*-
"""مسارات سجل الأحداث والحوادث (events) — انتقلت من nabd.py (Batch C).

يعيد استخدام نفس مرشّحات السجل (event_filters) وتسميات الأحداث (EVENT_LABELS)
دون تغيير السلوك، مع حقن تبعيات قاعدة البيانات والكتابة صراحةً.
"""
from __future__ import annotations

import csv
import io
import json
import time
from datetime import datetime

from flask import Blueprint, Response, jsonify, request

from backend.i18n import request_language, translate_row


def register(app, *, db_exec, log, _write_guard, SAMPLE_RANGES, get_language=None):
    """سجّل مسارات السجل والحوادث ويعيد الـ Blueprint."""
    bp = Blueprint("events", __name__)

    EVENT_LABELS = {
        "down": "سقوط جهاز", "up": "عودة جهاز", "unreachable": "تعذر الوصول",
        "new_device": "جهاز جديد", "ip_change": "تغيّر عنوان IP",
        "port_down": "سقوط منفذ", "high_cpu": "ارتفاع CPU المعالج",
        "high_mem": "ارتفاع الذاكرة", "high_rtt": "ارتفاع التأخير", "sfp_low": "ضعف SFP",
        "custom_sensor": "مستشعر مخصص", "maintenance_on": "بدء صيانة",
        "maintenance_off": "انتهاء صيانة", "reboot": "إعادة تشغيل",
        "new_client": "جهاز غير معروف على الواي فاي",
    }


    def event_filters():
        q = str(request.args.get("q") or "").strip()[:120]
        etype = str(request.args.get("type") or "").strip()[:40]
        name = str(request.args.get("name") or "").strip()[:120]
        rng = str(request.args.get("range") or "24h").strip()
        if rng not in SAMPLE_RANGES and rng != "all":
            rng = "24h"
        limit = request.args.get("limit", 200, type=int)
        if limit is None:
            limit = 200
        limit = max(1, min(2000, limit))
        clauses, args = [], []
        if rng != "all":
            clauses.append("ts>=?")
            args.append(time.time() - SAMPLE_RANGES[rng])
        if q:
            # LOWER لأن LIKE حساس لحالة الأحرف في PostgreSQL، والأنواع مخزنة بالإنجليزية
            like = "%" + q.lower() + "%"
            matched = [code for code, label in EVENT_LABELS.items() if q.lower() in label.lower()]
            parts = ["LOWER(name) LIKE ?", "LOWER(ip) LIKE ?", "LOWER(etype) LIKE ?"]
            args.extend([like] * 3)
            if matched:
                parts.append("etype IN (" + ",".join("?" * len(matched)) + ")")
                args.extend(matched)
            clauses.append("(" + " OR ".join(parts) + ")")
        if etype:
            clauses.append("etype=?")
            args.append(etype)
        if name:
            clauses.append("name=?")
            args.append(name)
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        return where, args, limit, {"q": q, "type": etype, "name": name,
                                    "range": rng, "limit": limit}


    @bp.route("/api/events")
    def api_events():
        where, args, limit, meta = event_filters()
        try:
            rows = db_exec("SELECT ts,name,ip,etype FROM events" + where +
                           " ORDER BY ts DESC LIMIT ?", tuple(args) + (limit,))
            counts = db_exec("SELECT etype, COUNT(*) FROM events" + where +
                             " GROUP BY etype ORDER BY COUNT(*) DESC", tuple(args))
        except Exception as e:
            log(f"تعذر جلب السجل: {e}")
            return jsonify({"ok": False, "error": "تعذر جلب السجل"}), 500
        return jsonify({
            "ok": True, "now": time.time(), "filters": meta,
            "events": [{"ts": r[0], "name": r[1], "ip": r[2], "type": r[3]} for r in rows],
            "total": sum(c[1] for c in counts),
            "types": [{"type": c[0], "count": c[1]} for c in counts],
        })


    @bp.route("/api/events/export")
    def api_events_export():
        where, args, _, meta = event_filters()
        try:
            rows = db_exec("SELECT ts,name,ip,etype FROM events" + where +
                           " ORDER BY ts DESC LIMIT 20000", tuple(args))
        except Exception as e:
            log(f"تعذر تصدير السجل: {e}")
            return jsonify({"ok": False, "error": "تعذر تصدير السجل"}), 500
        lang = request_language(request.args, request.headers,
                                default=get_language() if callable(get_language) else "ar")
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(translate_row(["الوقت", "الجهاز", "IP", "الحدث"], lang))
        for ts, name, ip, etype in rows:
            w.writerow(translate_row(
                [datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S"),
                 name, ip, EVENT_LABELS.get(etype, etype)], lang))
        return Response("\ufeff" + buf.getvalue(),
                        mimetype="text/csv; charset=utf-8",
                        headers={"Content-Disposition": 'attachment; filename="nabd-events.csv"'})


    @bp.route("/api/incidents")
    def api_incidents():
        state_f = request.args.get("state", "all")
        kind = request.args.get("kind", "")
        q = str(request.args.get("q") or "").strip().lower()[:120]
        days = max(1, min(365, request.args.get("days", 7, type=int) or 7))
        clauses, args = ["(ended IS NULL OR started>=?)"], [time.time() - days * 86400]
        if state_f == "open":
            clauses.append("ended IS NULL")
        elif state_f == "closed":
            clauses.append("ended IS NOT NULL")
        if kind in ("device", "port", "reboot"):
            clauses.append("kind=?")
            args.append(kind)
        if q:
            clauses.append("(LOWER(name) LIKE ? OR LOWER(ip) LIKE ? OR LOWER(cause) LIKE ? "
                           "OR LOWER(item) LIKE ?)")
            args.extend(["%" + q + "%"] * 4)
        try:
            rows = db_exec("SELECT uid,name,ip,kind,item,started,ended,cause,details,resolution,resolved_at,resolved_by FROM incidents "
                           "WHERE " + " AND ".join(clauses) +
                           " ORDER BY started DESC LIMIT 300", tuple(args))
        except Exception as e:
            log(f"تعذر جلب الانقطاعات: {e}")
            return jsonify({"ok": False, "error": "تعذر جلب الانقطاعات"}), 500
        try:
            feedback = {r[0]: {"verdict": r[1], "at": r[2]} for r in
                        db_exec("SELECT uid, verdict, at FROM diagnosis_feedback")}
        except Exception:
            feedback = {}
        now = time.time()
        items = [{"id": r[0], "name": r[1], "ip": r[2], "kind": r[3], "item": r[4],
                  "started": r[5], "ended": r[6], "cause": r[7],
                  "duration": max(0, (r[6] or now) - r[5]),
                  "details": json.loads(r[8] or "{}"),
                  "resolution": r[9] or "",
                  "resolved_at": r[10],
                  "resolved_by": r[11] or "",
                  "feedback": feedback.get(r[0])} for r in rows]
        return jsonify({"ok": True, "now": now, "incidents": items,
                        "open": sum(1 for x in items if x["ended"] is None)})


    @bp.route("/api/incidents/<uid>/feedback", methods=["POST"])
    def api_incident_feedback(uid):
        """تقييم المستخدم لصحة التشخيص: صحيح/غير صحيح/غير متأكد."""
        guard = _write_guard()
        if guard:
            return guard
        data = request.get_json(silent=True) or {}
        verdict = str(data.get("verdict") or "").strip().lower()
        if verdict not in ("correct", "wrong", "unsure"):
            return jsonify({"ok": False, "error": "تقييم غير صالح (correct/wrong/unsure)"}), 400
        try:
            rows = db_exec("SELECT name FROM incidents WHERE uid=?", (str(uid)[:64],))
        except Exception:
            rows = []
        if not rows:
            return jsonify({"ok": False, "error": "لم أجد الانقطاع"}), 404
        name = rows[0][0] or ""
        now = time.time()
        db_exec(
            "INSERT INTO diagnosis_feedback(uid,name,verdict,at) VALUES (?,?,?,?) "
            "ON CONFLICT(uid) DO UPDATE SET name=excluded.name, verdict=excluded.verdict, at=excluded.at",
            (str(uid)[:64], name, verdict, now))
        log(f"تقييم التشخيص لجهاز {name}: {verdict}")
        return jsonify({"ok": True, "uid": uid, "verdict": verdict, "at": now})

    @bp.route("/api/incidents/<uid>/note", methods=["POST"])
    def api_incident_note(uid):
        """إضافة ملاحظة/حل للحادثة (قاعدة معرفة)."""
        guard = _write_guard()
        if guard:
            return guard
        data = request.get_json(silent=True) or {}
        note = str(data.get("note") or data.get("resolution") or "").strip()[:1000]
        if not note:
            return jsonify({"ok": False, "error": "اكتب ملاحظة أو سبب الحل"}), 400
        try:
            rows = db_exec("SELECT name, ended FROM incidents WHERE uid=?", (str(uid)[:64],))
        except Exception:
            rows = []
        if not rows:
            return jsonify({"ok": False, "error": "لم أجد الحادثة"}), 404
        name = rows[0][0] or ""
        now = time.time()
        role = getattr(getattr(request, "environ", {}), "get", lambda *a, **k: None)("REMOTE_USER") or ""
        # try flask g
        try:
            from flask import g
            role = getattr(g, "role", "") or role
        except Exception:
            pass
        db_exec("UPDATE incidents SET resolution=?, resolved_at=?, resolved_by=? WHERE uid=?",
                (note, now, str(role)[:64], str(uid)[:64]))
        log(f"ملاحظة حادثة لـ {name}: {note[:80]}")
        return jsonify({"ok": True, "uid": uid, "resolution": note, "resolved_at": now})

    @bp.route("/api/incidents/suggestions")
    def api_incident_suggestions():
        """آخر الحلول المسجلة لجهاز معيّن (اقتراح حل تلقائي)."""
        name = str(request.args.get("name") or "").strip()[:200]
        if not name:
            return jsonify({"ok": False, "error": "name مطلوب"}), 400
        try:
            rows = db_exec(
                "SELECT uid, started, ended, cause, resolution, resolved_at FROM incidents "
                "WHERE name=? AND resolution IS NOT NULL AND resolution<>'' "
                "ORDER BY COALESCE(resolved_at, ended, started) DESC LIMIT 3",
                (name,))
        except Exception as e:
            log(f"تعذر جلب حلول سابقة: {e}")
            return jsonify({"ok": False, "error": "تعذر جلب الحلول"}), 500
        items = [{"id": r[0], "started": r[1], "ended": r[2], "cause": r[3] or "",
                  "resolution": r[4] or "", "resolved_at": r[5]} for r in rows]
        return jsonify({"ok": True, "name": name, "items": items})

    @bp.route("/api/incidents/summary")
    def api_incidents_summary():
        """بدايات انقطاع الأجهزة خلال آخر 7 أيام لرسوم الصفحة الرئيسية."""
        since = time.time() - 7 * 86400
        try:
            rows = db_exec("SELECT name,started FROM incidents WHERE kind='device' AND started>=? "
                           "ORDER BY started DESC LIMIT 5000", (since,))
        except Exception as e:
            log(f"تعذر تلخيص الانقطاعات: {e}")
            return jsonify({"ok": False, "error": "تعذر تلخيص الانقطاعات"}), 500
        return jsonify({"ok": True, "now": time.time(),
                        "starts": [{"name": r[0], "at": r[1]} for r in rows]})

    app.register_blueprint(bp)
    return bp
