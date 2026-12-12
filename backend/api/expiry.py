# -*- coding: utf-8 -*-
"""فحص انتهاء شهادات SSL والنطاقات."""
from __future__ import annotations

from flask import Blueprint, jsonify


def register(app, *, guard, status_get, run_check):
    bp = Blueprint("expiry_monitor", __name__)

    @bp.route("/api/expiry/status")
    def api_expiry_status():
        return jsonify(status_get())

    @bp.route("/api/expiry/run", methods=["POST"])
    def api_expiry_run():
        blocked = guard()
        if blocked:
            return blocked
        run_check(force=True)
        return jsonify(status_get())

    app.register_blueprint(bp)
    return bp
