# -*- coding: utf-8 -*-
"""مسارات البنية التحتية للقراءة فقط (السويتشات ونقاط الوصول مع منافذها).

خطوة ضمن تفكيك nabd.py (المرحلة 2). تستقبل لقطات آمنة من الحالة بدل الوصول
المباشر إلى القواميس العامة.
"""
from __future__ import annotations

import time

from flask import Blueprint, jsonify


def register(app, *, devices_snapshot, states_snapshot, snmp_enabled, infra_types):
    """يسجّل مسار /api/infra ويعيد الـ Blueprint.

    devices_snapshot() -> dict[name, dict]  : نسخ من الأجهزة تحت قفلها.
    states_snapshot()  -> dict[name, dict]  : نسخ عميقة من حالة SNMP تحت قفلها.
    """
    bp = Blueprint("infra", __name__)

    @bp.route("/api/infra")
    def api_infra():
        """السويتشات ونقاط الوصول والراوترات مع منافذها وعملائها."""
        devs = devices_snapshot()
        states = states_snapshot()
        out = []
        for name, d in devs.items():
            kind = (d.get("kind") or "").lower()
            kind_type = next((t for t, kinds in infra_types.items() if kind in kinds), None)
            if not kind_type:
                continue
            st = states.get(name) or {}
            clients = [w for w in (st.get("wifi") or []) if w.get("kind") == "client"]
            signals = [w["signal"] for w in clients
                       if isinstance(w.get("signal"), (int, float))]
            children = [c for c in devs.values() if c["parent"] == name]
            out.append({
                "name": name, "ip": d["ip"], "type": kind_type, "group": d["group"],
                "eff": d["eff"], "rtt": d["rtt"], "since": d["since"],
                "snmp_ok": bool(st.get("ok")), "snmp_error": st.get("error") or "",
                "snmp_at": st.get("at"),
                "cpu": st.get("cpu"), "mem": (st.get("mem") or {}).get("pct"),
                "temp": st.get("temp"),
                "uptime": (st.get("sys") or {}).get("uptime_seconds"),
                "traffic": st.get("total") or {},
                "ports": [{"name": r.get("name"), "alias": r.get("alias") or "",
                           "up": r.get("oper") == 1, "disabled": r.get("admin") == 2,
                           "speed": r.get("speed"),
                           "errors": (r.get("in_errors") or 0) + (r.get("out_errors") or 0),
                           "devices": [c["name"] for c in children
                                       if c.get("parent_port") and
                                       c["parent_port"].lower() == str(r.get("name")).lower()]}
                          for r in (st.get("interfaces") or [])],
                "clients": [{"name": w.get("name") or w.get("mac") or "—",
                             "mac": w.get("mac"), "signal": w.get("signal"),
                             "ssid": w.get("ssid")} for w in clients],
                "weak_clients": sum(1 for v in signals if v < -75),
                "avg_signal": round(sum(signals) / len(signals)) if signals else None,
                "children": [{"name": c["name"], "eff": c["eff"]} for c in children],
            })
        order = {"down": 0, "unreachable": 1, "unknown": 2, "up": 3}
        out.sort(key=lambda x: (order.get(x["eff"], 9), x["name"]))
        return jsonify({"ok": True, "now": time.time(),
                        "snmp_enabled": bool(snmp_enabled()), "devices": out})

    app.register_blueprint(bp)
    return bp
