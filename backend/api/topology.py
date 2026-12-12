# -*- coding: utf-8 -*-
"""API لاكتشاف الطوبولوجيا (LLDP/CDP) واقتراح/تطبيق الروابط."""
from __future__ import annotations

from flask import Blueprint, jsonify, request


def register(app, *, guard, discover, apply_links, status_get):
    bp = Blueprint("topology_auto", __name__)

    @bp.route("/api/topology/discover")
    def api_topology_discover():
        return jsonify(discover())

    @bp.route("/api/topology/status")
    def api_topology_status():
        return jsonify(status_get())

    @bp.route("/api/topology/apply", methods=["POST"])
    def api_topology_apply():
        blocked = guard()
        if blocked:
            return blocked
        data = request.get_json(silent=True) or {}
        links = data.get("links") or []
        dry = bool(data.get("dry_run"))
        return jsonify(apply_links(links, dry_run=dry))

    app.register_blueprint(bp)
    return bp
