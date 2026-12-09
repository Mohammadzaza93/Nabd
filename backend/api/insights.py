# -*- coding: utf-8 -*-
"""مسارات قراءة فقط تُوصّل حالات الاستخدام الأربع (insights).

طبقة API تعتمد على `backend.application` فقط، وتستقبل لقطات جاهزة من الحالة
(أجهزة/تنبيهات) ودالة تشخيص نقية، فلا تلمس القواميس العامة ولا قاعدة البيانات.
كل المخرجات تمر عبر `backend.domain` (تنقية الحساس)، لذا لا تُسرّب أسراراً.
"""
from __future__ import annotations

from flask import Blueprint, jsonify

from backend.application.use_cases import (
    AnalyzeDevice,
    GetDeviceStatus,
    GetNetworkTopology,
    ListActiveAlerts,
)


def register(app, *, devices_snapshot, alerts_snapshot, diagnose):
    """يسجّل مسارات insights ويعيد الـ Blueprint.

    devices_snapshot() -> dict[name, dict] : نسخ آمنة من الأجهزة.
    alerts_snapshot()  -> list[dict]       : التنبيهات النشطة الحالية.
    diagnose(name, devices, ...)           : محلّل تشخيص نقي.
    """
    bp = Blueprint("insights", __name__)

    def _reply(out):
        return jsonify(out), (200 if out.get("ok") else 404)

    @bp.route("/api/insights/device/<name>")
    def api_insight_device(name):
        return _reply(GetDeviceStatus(devices_snapshot).execute(name))

    @bp.route("/api/insights/topology")
    def api_insight_topology():
        return jsonify(GetNetworkTopology(devices_snapshot).execute())

    @bp.route("/api/insights/alerts")
    def api_insight_alerts():
        return jsonify(ListActiveAlerts(alerts_snapshot).execute())

    @bp.route("/api/insights/analyze/<name>")
    def api_insight_analyze(name):
        return _reply(AnalyzeDevice(devices_snapshot, diagnose).execute(name))

    app.register_blueprint(bp)
    return bp
