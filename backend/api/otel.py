# -*- coding: utf-8 -*-
"""Minimal OpenTelemetry (OTLP/HTTP JSON) ingest + local visualization (MVP+)."""

from __future__ import annotations

import time
from collections import deque
from flask import Blueprint, jsonify, request

OTEL_LIMITS = {"traces": 500, "metrics": 500, "logs": 500}
OTEL_STATE = {
    "enabled": True,
    "traces": deque(maxlen=OTEL_LIMITS["traces"]),
    "metrics": deque(maxlen=OTEL_LIMITS["metrics"]),
    "logs": deque(maxlen=OTEL_LIMITS["logs"]),
    "stats": {"traces": 0, "metrics": 0, "logs": 0, "last_ts": None, "errors": 0},
}


def _now():
    return time.time()


def _safe_str(v, n=200):
    try:
        return str(v)[:n]
    except Exception:
        return ""


def _attr_value(v):
    if not isinstance(v, dict):
        return v
    for k in ("stringValue", "strValue", "intValue", "doubleValue", "boolValue"):
        if k in v and v[k] is not None:
            return v[k]
    return None


def _attrs_to_map(attrs):
    out = {}
    for a in (attrs or []):
        if not isinstance(a, dict):
            continue
        key = _safe_str(a.get("key"), 80)
        if not key:
            continue
        out[key] = _attr_value(a.get("value"))
    return out


def _resource_meta(resource):
    attrs = _attrs_to_map((resource or {}).get("attributes") or [])
    service = _safe_str(attrs.get("service.name") or attrs.get("service") or "", 120)
    host = _safe_str(attrs.get("host.name") or attrs.get("hostname") or attrs.get("net.host.name") or "", 120)
    device = _safe_str(attrs.get("device.name") or attrs.get("nabd.device") or attrs.get("device") or "", 120)
    env = _safe_str(attrs.get("deployment.environment") or attrs.get("env") or "", 60)
    return {"service": service, "host": host, "device": device, "env": env}


def _match(item, q="", service="", kind=""):
    q = (q or "").strip().lower()
    service = (service or "").strip().lower()
    kind = (kind or "").strip().lower()
    if service and service not in str(item.get("service") or "").lower():
        return False
    if kind and kind != str(item.get("kind") or item.get("type") or "").lower():
        return False
    if q:
        hay = " ".join([
            str(item.get("name") or ""),
            str(item.get("body") or ""),
            str(item.get("service") or ""),
            str(item.get("host") or ""),
            str(item.get("device") or ""),
            str(item.get("traceId") or ""),
            str(item.get("spanId") or ""),
            str(item.get("status") or ""),
            str(item.get("severity") or ""),
        ]).lower()
        if q not in hay:
            return False
    return True


def _filtered(items, q="", service="", kind="", limit=50):
    out = []
    for it in items:
        if _match(it, q=q, service=service, kind=kind):
            out.append(it)
            if len(out) >= limit:
                break
    return out


def _count_otlp_traces(payload):
    n = 0
    for rs in (payload or {}).get("resourceSpans", []) or []:
        meta = _resource_meta(rs.get("resource") or {})
        for ss in rs.get("scopeSpans", []) or []:
            spans = ss.get("spans", []) or []
            n += len(spans)
            for sp in spans[:100]:
                attrs = _attrs_to_map(sp.get("attributes") or [])
                service = _safe_str(attrs.get("service.name") or meta.get("service") or "", 120)
                host = _safe_str(attrs.get("host.name") or meta.get("host") or "", 120)
                device = _safe_str(attrs.get("device.name") or attrs.get("nabd.device") or meta.get("device") or "", 120)
                OTEL_STATE["traces"].appendleft({
                    "ts": _now(),
                    "name": _safe_str(sp.get("name"), 120),
                    "traceId": _safe_str(sp.get("traceId"), 64),
                    "spanId": _safe_str(sp.get("spanId"), 32),
                    "kind": sp.get("kind"),
                    "service": service,
                    "host": host,
                    "device": device,
                    "env": meta.get("env") or "",
                    "startTimeUnixNano": _safe_str(sp.get("startTimeUnixNano"), 40),
                    "endTimeUnixNano": _safe_str(sp.get("endTimeUnixNano"), 40),
                    "status": ((sp.get("status") or {}).get("code")) if isinstance(sp.get("status"), dict) else None,
                })
    return n


def _count_otlp_metrics(payload):
    n = 0
    for rm in (payload or {}).get("resourceMetrics", []) or []:
        meta = _resource_meta(rm.get("resource") or {})
        for sm in rm.get("scopeMetrics", []) or []:
            metrics = sm.get("metrics", []) or []
            n += len(metrics)
            for m in metrics[:100]:
                OTEL_STATE["metrics"].appendleft({
                    "ts": _now(),
                    "name": _safe_str(m.get("name"), 120),
                    "unit": _safe_str(m.get("unit"), 40),
                    "type": next((k for k in ("gauge","sum","histogram","exponentialHistogram","summary") if k in m), "unknown"),
                    "service": meta.get("service") or "",
                    "host": meta.get("host") or "",
                    "device": meta.get("device") or "",
                })
    return n


def _count_otlp_logs(payload):
    n = 0
    for rl in (payload or {}).get("resourceLogs", []) or []:
        meta = _resource_meta(rl.get("resource") or {})
        for sl in rl.get("scopeLogs", []) or []:
            recs = sl.get("logRecords", []) or []
            n += len(recs)
            for r in recs[:100]:
                attrs = _attrs_to_map(r.get("attributes") or [])
                body = r.get("body")
                msg = ""
                if isinstance(body, dict):
                    msg = body.get("stringValue") or body.get("strValue") or ""
                    if not msg:
                        for k, v in body.items():
                            if isinstance(v, (str, int, float, bool)):
                                msg = f"{k}={v}"
                                break
                elif body is not None:
                    msg = str(body)
                OTEL_STATE["logs"].appendleft({
                    "ts": _now(),
                    "severity": _safe_str(r.get("severityText") or r.get("severityNumber"), 30),
                    "body": _safe_str(msg, 300),
                    "traceId": _safe_str(r.get("traceId"), 64),
                    "spanId": _safe_str(r.get("spanId"), 32),
                    "service": _safe_str(attrs.get("service.name") or meta.get("service") or "", 120),
                    "host": _safe_str(attrs.get("host.name") or meta.get("host") or "", 120),
                    "device": _safe_str(attrs.get("device.name") or attrs.get("nabd.device") or meta.get("device") or "", 120),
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
        q = (request.args.get("q") or "").strip()
        service = (request.args.get("service") or "").strip()
        kind = (request.args.get("kind") or "").strip()
        traces = _filtered(OTEL_STATE["traces"], q=q, service=service, kind=kind, limit=50)
        logs = _filtered(OTEL_STATE["logs"], q=q, service=service, kind=kind, limit=50)
        metrics = _filtered(OTEL_STATE["metrics"], q=q, service=service, kind=kind, limit=50)
        services = sorted({str(x.get("service") or "").strip() for x in list(OTEL_STATE["traces"]) + list(OTEL_STATE["logs"]) + list(OTEL_STATE["metrics"]) if str(x.get("service") or "").strip()})[:50]
        return jsonify({
            "ok": True,
            "enabled": bool(OTEL_STATE.get("enabled", True)),
            "limits": dict(OTEL_LIMITS),
            "retention": {"type": "in_memory_ring_buffer", "max_per_signal": OTEL_LIMITS["traces"], "note": "أحدث البيانات فقط (بدون تخزين تاريخي طويل)."},
            "filters": {"q": q, "service": service, "kind": kind},
            "services": services,
            "counts": {
                "traces": st.get("traces", 0),
                "metrics": st.get("metrics", 0),
                "logs": st.get("logs", 0),
                "errors": st.get("errors", 0),
            },
            "last_ts": st.get("last_ts"),
            "recent": {
                "traces": traces,
                "metrics": metrics,
                "logs": logs,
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
