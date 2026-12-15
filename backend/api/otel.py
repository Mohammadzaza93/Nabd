# -*- coding: utf-8 -*-
"""Minimal OpenTelemetry (OTLP/HTTP JSON) ingest + local visualization."""

from __future__ import annotations

import time
from collections import deque
from flask import Blueprint, jsonify, request

OTEL_STATE = {
    "enabled": True,
    "traces": deque(maxlen=500),
    "metrics": deque(maxlen=500),
    "logs": deque(maxlen=500),
    "stats": {"traces": 0, "metrics": 0, "logs": 0, "last_ts": None, "errors": 0},
}


def _now():
    return time.time()


def _safe_str(v, n=200):
    try:
        return str(v)[:n]
    except Exception:
        return ""


def _count_otlp_traces(payload):
    n = 0
    for rs in (payload or {}).get("resourceSpans", []) or []:
        for ss in rs.get("scopeSpans", []) or []:
            spans = ss.get("spans", []) or []
            n += len(spans)
            for sp in spans[:50]:
                OTEL_STATE["traces"].appendleft({
                    "ts": _now(),
                    "name": _safe_str(sp.get("name"), 120),
                    "traceId": _safe_str(sp.get("traceId"), 64),
                    "spanId": _safe_str(sp.get("spanId"), 32),
                    "kind": sp.get("kind"),
                    "startTimeUnixNano": _safe_str(sp.get("startTimeUnixNano"), 40),
                    "endTimeUnixNano": _safe_str(sp.get("endTimeUnixNano"), 40),
                    "status": ((sp.get("status") or {}).get("code")) if isinstance(sp.get("status"), dict) else None,
                })
    return n


def _count_otlp_metrics(payload):
    n = 0
    for rm in (payload or {}).get("resourceMetrics", []) or []:
        for sm in rm.get("scopeMetrics", []) or []:
            metrics = sm.get("metrics", []) or []
            n += len(metrics)
            for m in metrics[:50]:
                OTEL_STATE["metrics"].appendleft({
                    "ts": _now(),
                    "name": _safe_str(m.get("name"), 120),
                    "unit": _safe_str(m.get("unit"), 40),
                    "type": next((k for k in ("gauge","sum","histogram","exponentialHistogram","summary") if k in m), "unknown"),
                })
    return n


def _count_otlp_logs(payload):
    n = 0
    for rl in (payload or {}).get("resourceLogs", []) or []:
        for sl in rl.get("scopeLogs", []) or []:
            recs = sl.get("logRecords", []) or []
            n += len(recs)
            for r in recs[:50]:
                body = r.get("body")
                msg = ""
                if isinstance(body, dict):
                    msg = body.get("stringValue") or body.get("strValue") or ""
                    if not msg:
                        # try first scalar
                        for k,v in body.items():
                            if isinstance(v,(str,int,float,bool)):
                                msg = f"{k}={v}"; break
                elif body is not None:
                    msg = str(body)
                OTEL_STATE["logs"].appendleft({
                    "ts": _now(),
                    "severity": _safe_str(r.get("severityText") or r.get("severityNumber"), 30),
                    "body": _safe_str(msg, 300),
                    "traceId": _safe_str(r.get("traceId"), 64),
                    "spanId": _safe_str(r.get("spanId"), 32),
                })
    return n


def register(app, *, guard=None):
    bp = Blueprint("otel", __name__)

    def _guard():
        if guard is None:
            return None
        return guard()

    @bp.route("/api/otel/status")
    def otel_status():
        blocked = _guard()
        if blocked:
            return blocked
        st = OTEL_STATE["stats"]
        return jsonify({
            "ok": True,
            "enabled": bool(OTEL_STATE.get("enabled", True)),
            "counts": {
                "traces": st.get("traces", 0),
                "metrics": st.get("metrics", 0),
                "logs": st.get("logs", 0),
                "errors": st.get("errors", 0),
            },
            "last_ts": st.get("last_ts"),
            "recent": {
                "traces": list(OTEL_STATE["traces"])[:50],
                "metrics": list(OTEL_STATE["metrics"])[:50],
                "logs": list(OTEL_STATE["logs"])[:50],
            }
        })

    @bp.route("/api/otel/v1/traces", methods=["POST"])
    def otel_traces():
        blocked = _guard()
        if blocked:
            return blocked
        payload = request.get_json(silent=True) or {}
        try:
            n = _count_otlp_traces(payload)
            OTEL_STATE["stats"]["traces"] += n
            OTEL_STATE["stats"]["last_ts"] = _now()
            return jsonify({"ok": True, "accepted_spans": n})
        except Exception:
            OTEL_STATE["stats"]["errors"] += 1
            return jsonify({"ok": False, "error": "invalid otlp traces payload"}), 400

    @bp.route("/api/otel/v1/metrics", methods=["POST"])
    def otel_metrics():
        blocked = _guard()
        if blocked:
            return blocked
        payload = request.get_json(silent=True) or {}
        try:
            n = _count_otlp_metrics(payload)
            OTEL_STATE["stats"]["metrics"] += n
            OTEL_STATE["stats"]["last_ts"] = _now()
            return jsonify({"ok": True, "accepted_metrics": n})
        except Exception:
            OTEL_STATE["stats"]["errors"] += 1
            return jsonify({"ok": False, "error": "invalid otlp metrics payload"}), 400

    @bp.route("/api/otel/v1/logs", methods=["POST"])
    def otel_logs():
        blocked = _guard()
        if blocked:
            return blocked
        payload = request.get_json(silent=True) or {}
        try:
            n = _count_otlp_logs(payload)
            OTEL_STATE["stats"]["logs"] += n
            OTEL_STATE["stats"]["last_ts"] = _now()
            return jsonify({"ok": True, "accepted_log_records": n})
        except Exception:
            OTEL_STATE["stats"]["errors"] += 1
            return jsonify({"ok": False, "error": "invalid otlp logs payload"}), 400

    app.register_blueprint(bp)
    return bp
