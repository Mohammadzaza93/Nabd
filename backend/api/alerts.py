# -*- coding: utf-8 -*-
"""مسارات التنبيهات والبث الحي (SSE).

خطوة ضمن تفكيك nabd.py (المرحلة 2). يستقبل الـBlueprint منفّذات جاهزة
(`active_alerts`, `ack_alert`, `bump_status`) ودالة انتظار لحالة الحالة
(`status_wait`) بدل الاعتماد على المتغيرات العامة وقفلها مباشرة.
"""
from __future__ import annotations

import json
import time

from flask import Blueprint, Response, jsonify, request, stream_with_context

SSE_STATS = {"active": 0, "connections": 0, "events": 0, "keepalives": 0}


def register(app, *, active_alerts, ack_alert, bump_status, ack_statuses,
             status_wait, guard, problems_snapshot=None):
    """يسجّل مسارات التنبيهات ويعيد الـ Blueprint.

    status_wait(last_seen, timeout) -> int : ينتظر تغيّر الحالة ويعيد الإصدار
    الحالي (نفس القيمة إن انتهت المدة بلا تغيير). يتولى القفل داخلياً.
    """
    bp = Blueprint("alerts", __name__)

    @bp.route("/api/alerts")
    def api_alerts():
        return jsonify(active_alerts())

    @bp.route("/api/problems")
    def api_problems():
        """مركز حل المشاكل: وين المشكلة، شو هي، وكيف تنحل خطوة بخطوة."""
        if problems_snapshot is None:
            return jsonify({"ok": False, "error": "مركز حل المشاكل غير مهيأ"}), 503
        return jsonify(problems_snapshot())

    @bp.route("/api/stream")
    def api_stream():
        """SSE: يُخطر اللوحة فور تغيّر الحالة بدل انتظار الـ polling."""
        def events():
            SSE_STATS["active"] = max(0, int(SSE_STATS.get("active", 0))) + 1
            SSE_STATS["connections"] = int(SSE_STATS.get("connections", 0)) + 1
            try:
                try:
                    last_seen = int(request.headers.get("Last-Event-ID") or request.args.get("last_rev") or -1)
                except Exception:
                    last_seen = -1
                yield "retry: 3000\n\n"
                # دورة انتظار واحدة لكل اتصال؛ EventSource يعيد الاتصال تلقائياً (يحرر خيط Waitress)
                rev = status_wait(last_seen, 20)
                if rev == last_seen:
                    SSE_STATS["keepalives"] = int(SSE_STATS.get("keepalives", 0)) + 1
                    yield ": keepalive\n\n"
                    return
                SSE_STATS["events"] = int(SSE_STATS.get("events", 0)) + 1
                yield f"id: {rev}\n"
                yield ("event: status\ndata: " + json.dumps(
                    {"rev": rev, "at": time.time()},
                    separators=(",", ":")) + "\n\n")
            finally:
                SSE_STATS["active"] = max(0, int(SSE_STATS.get("active", 0)) - 1)
        return Response(stream_with_context(events()),
                        mimetype="text/event-stream",
                        headers={"Cache-Control": "no-cache",
                                 "X-Accel-Buffering": "no"})

    @bp.route("/api/alerts/ack", methods=["POST"])
    def api_alerts_ack():
        blocked = guard()
        if blocked:
            return blocked
        data = request.get_json(silent=True) or {}
        key = str(data.get("key") or "").strip()
        if not key or len(key) > 200:
            return jsonify({"ok": False, "error": "مفتاح التنبيه غير صالح"}), 400
        ack = bool(data.get("ack", True))
        status = str(data.get("status") or ("acknowledged" if ack else "")).strip().lower()
        note = str(data.get("note") or "").strip()[:500]
        name = str(data.get("name") or "").strip()[:200]
        if ack and status not in ack_statuses:
            return jsonify({"ok": False,
                            "error": "حالة غير صالحة (acknowledged/in_progress/resolved)"}), 400
        ack_alert(key, ack, status=status or "acknowledged", note=note, name=name)
        bump_status()
        return jsonify({"ok": True, "key": key, "acked": ack,
                        "status": status if ack else "", "note": note})

    app.register_blueprint(bp)
    return bp
