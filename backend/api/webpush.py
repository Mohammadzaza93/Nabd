# -*- coding: utf-8 -*-
"""مسارات Web Push: المفتاح العام والاشتراك وإلغاؤه والاختبار."""
from __future__ import annotations

from flask import Blueprint, jsonify, request


def register(app, *, _write_guard, get_webpush, now_str):
    bp = Blueprint("webpush", __name__)

    @bp.route("/api/push/key")
    def api_push_key():
        svc = get_webpush()
        return jsonify({"key": svc.public_key_b64(),
                        "subscriptions": svc.count()})

    @bp.route("/api/push/subscribe", methods=["POST"])
    def api_push_subscribe():
        guard = _write_guard()
        if guard:
            return guard
        ok = get_webpush().subscribe(request.get_json(silent=True) or {})
        if not ok:
            return jsonify({"ok": False, "error": "اشتراك غير صالح"}), 400
        return jsonify({"ok": True, "subscriptions": get_webpush().count()})

    @bp.route("/api/push/unsubscribe", methods=["POST"])
    def api_push_unsubscribe():
        guard = _write_guard()
        if guard:
            return guard
        endpoint = (request.get_json(silent=True) or {}).get("endpoint", "")
        get_webpush().unsubscribe(endpoint)
        return jsonify({"ok": True, "subscriptions": get_webpush().count()})

    @bp.route("/api/push/test", methods=["POST"])
    def api_push_test():
        guard = _write_guard()
        if guard:
            return guard
        sent = get_webpush().send_all(
            f"💓 نبض: رسالة تجريبية ناجحة\nالوقت: {now_str()}")
        return jsonify({"ok": sent > 0, "sent": sent})

    app.register_blueprint(bp)
    return bp
