# -*- coding: utf-8 -*-
"""Ingest API لوكلاء الفحص الموزعين (Remote Agents)."""
from __future__ import annotations

from flask import Blueprint, jsonify, request


def register(app, *, ingest, status_get, make_config, guard, get_config):
    bp = Blueprint("agents_ingest", __name__)

    @bp.route("/api/agents/status")
    def api_agents_status():
        return jsonify(status_get())

    @bp.route("/api/agents/config-template", methods=["POST"])
    def api_agents_config_template():
        blocked = guard()
        if blocked:
            return blocked
        data = request.get_json(silent=True) or {}
        return jsonify(make_config(data, request.host_url))

    @bp.route("/api/agent/config")
    def api_agent_config():
        res = get_config(request)
        if isinstance(res, tuple) and len(res) == 2:
            return jsonify(res[0]), res[1]
        return jsonify(res)

    @bp.route("/api/agent/ingest", methods=["POST"])
    def api_agent_ingest():
        data = request.get_json(silent=True) or {}
        res = ingest(request, data)
        if isinstance(res, tuple) and len(res) == 2:
            return jsonify(res[0]), res[1]
        return jsonify(res)

    app.register_blueprint(bp)
    return bp
