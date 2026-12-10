# -*- coding: utf-8 -*-
"""خدمة التنبيهات: تجميع مشاكل ping وSNMP الحالية في قائمة مركزة.

الخدمة لا تعرف Flask ولا تقرأ الإعدادات بنفسها؛ تُحقن فيها لقطة الأجهزة وحالة
SNMP ودالة قاعدة البيانات وحدود العتبات من طبقة التركيب في ``nabd.py``.
هذا يبقي الحساب قابلاً للاختبار وحده، ويحافظ على نفس مخرجات ``active_alerts``
السابقة حرفياً.
"""
from __future__ import annotations

import time


class AlertService:
    """يبني قائمة التنبيهات النشطة مع حالات الإقرار والصيانة."""

    def __init__(
        self,
        *,
        db_exec,
        devices_snapshot,
        get_snmp,
        snmp_lock,
        get_snmp_state,
        maintenance_map,
        as_int,
        as_range,
        dev_limit,
    ):
        self._db_exec = db_exec
        self._devices_snapshot = devices_snapshot
        self._get_snmp = get_snmp
        self._snmp_lock = snmp_lock
        self._get_snmp_state = get_snmp_state
        self._maintenance_map = maintenance_map
        self._as_int = as_int
        self._as_range = as_range
        self._dev_limit = dev_limit

    def active_alerts(self):
        """يجمع المشاكل الحالية من ping وSNMP في قائمة مركز التنبيهات."""
        db_exec = self._db_exec
        dev_limit = self._dev_limit
        now = time.time()
        maint = self._maintenance_map()
        ack_map = {}
        try:
            for r in db_exec("SELECT key, status, note, at, updated_at, name FROM alert_acks"):
                ack_map[r[0]] = {
                    "status": r[1] or "acknowledged",
                    "note": r[2] or "",
                    "at": r[3],
                    "updated_at": r[4] or r[3],
                    "name": r[5] or "",
                }
        except Exception:
            try:
                ack_map = {r[0]: {"status": "acknowledged", "note": "", "at": r[2],
                                  "updated_at": r[2], "name": r[1] or ""}
                           for r in db_exec("SELECT key, name, at FROM alert_acks")}
            except Exception:
                ack_map = {}
        devices = self._devices_snapshot()
        devs = list(devices.values()) if isinstance(devices, dict) else list(devices)
        with self._snmp_lock:
            states = {n: dict(s) for n, s in self._get_snmp_state().items()}
        snmp = self._get_snmp() or {}
        global_cpu = self._as_int(snmp.get("cpu_warn", 85), 85, 1)
        global_mem = self._as_int(snmp.get("mem_warn", 85), 85, 1)
        global_rtt = self._as_range(snmp.get("rtt_warn", 200.0), 200.0, 1, 600000)
        global_sfp = self._as_range(snmp.get("sfp_rx_min", -20.0), -20.0, -60, 10)
        alerts = []
        try:
            causes = dict(db_exec("SELECT name,cause FROM incidents WHERE kind='device' "
                                  "AND ended IS NULL"))
        except Exception:
            causes = {}

        def add(key, d, severity, etype, message, since, detail=""):
            ack = ack_map.get(key) or {}
            alerts.append({
                "key": key, "name": d["name"], "ip": d["ip"],
                "group": d.get("group") or "—", "severity": severity,
                "type": etype, "message": message, "since": since,
                "duration": max(0, now - since) if since else 0,
                "detail": detail, "acked": key in ack_map,
                "ack_status": ack.get("status") or "",
                "ack_note": ack.get("note") or "",
                "ack_at": ack.get("updated_at") or ack.get("at"),
            })

        for d in devs:
            name = d["name"]
            if name in maint:
                continue
            if d["eff"] == "down":
                add("device:" + name, d, "critical", "device_down",
                    "الجهاز لا يستجيب للـ ping", d.get("down_at") or d.get("since"),
                    "السبب المرجّح: " + causes.get(name, "قيد التشخيص"))
            elif d["eff"] == "unreachable":
                add("unreachable:" + name, d, "warning", "unreachable",
                    "لا يمكن الوصول إليه بسبب توقف جهاز أعلى", d.get("since"),
                    "تابع الجهاز الأب: " + (d.get("parent") or "—"))
            if d["eff"] in ("down", "unreachable", "unknown"):
                continue
            st = states.get(name)
            if not st or not st.get("ok"):
                continue
            cpu_warn = dev_limit(d, "cpu_warn", global_cpu)
            mem_warn = dev_limit(d, "mem_warn", global_mem)
            rtt_warn = dev_limit(d, "rtt_warn", global_rtt)
            sfp_min = dev_limit(d, "sfp_rx_min", global_sfp)
            cpu = st.get("cpu")
            if isinstance(cpu, (int, float)) and cpu >= cpu_warn:
                add("cpu:" + name, d, "warning", "high_cpu",
                    "ارتفاع حمل المعالج", st.get("at") or now,
                    f"CPU: {round(cpu)}% (الحد {cpu_warn}%)")
            mem_pct = st.get("mem_pct")
            if isinstance(mem_pct, (int, float)) and mem_pct >= mem_warn:
                add("mem:" + name, d, "warning", "high_mem",
                    "ارتفاع استخدام الذاكرة", st.get("at") or now,
                    f"الذاكرة: {mem_pct}% (الحد {mem_warn}%)")
            rtt = d.get("rtt")
            if isinstance(rtt, (int, float)) and rtt >= rtt_warn:
                add("rtt:" + name, d, "warning", "high_rtt",
                    "ارتفاع تأخير الاتصال", st.get("at") or now,
                    f"RTT: {round(rtt)} ms (الحد {round(rtt_warn)} ms)")
            down_ports = []
            for r in (st.get("interfaces") or []):
                if (r.get("admin") == 1 and r.get("oper") != 1 and
                        ((r.get("in_octets") or 0) > 0 or (r.get("out_octets") or 0) > 0)):
                    down_ports.append(r)
            for r in down_ports[:8]:
                add("port:" + name + ":" + str(r.get("name")), d, "warning", "port_down",
                    "منفذ مستخدم متوقف: " + str(r.get("name")), st.get("at") or now,
                    "السرعة: " + str(r.get("speed") or "—") + " Mbps")
            if len(down_ports) > 8:
                add("ports:" + name, d, "warning", "port_down",
                    f"منافذ متوقفة إضافية: {len(down_ports) - 8}", st.get("at") or now)
            for r in (st.get("sfp") or []):
                rx = r.get("rx")
                low = r.get("rx_loss") or (isinstance(rx, (int, float)) and -60 <= rx <= sfp_min)
                if low:
                    add("sfp:" + name + ":" + str(r.get("name")), d, "critical",
                        "sfp_low", "ضعف إشارة SFP: " + str(r.get("name")),
                        st.get("at") or now,
                        "الاستقبال: " + str(rx) + " dBm (الحد " + str(sfp_min) + " dBm)")
            for r in (st.get("sensors") or []):
                if r.get("state") not in ("warning", "critical"):
                    continue
                shown = r.get("value")
                shown = "—" if shown is None else str(shown) + (r.get("unit") or "")
                add("sensor:" + name + ":" + str(r.get("name")), d,
                    "critical" if r.get("state") == "critical" else "warning",
                    "custom_sensor", "مستشعر مخصص: " + str(r.get("name")),
                    st.get("at") or now,
                    f"القيمة: {shown} | الحالة: {r.get('state')}")

        order = {"critical": 0, "warning": 1, "info": 2}
        alerts.sort(key=lambda a: (order.get(a["severity"], 9), -a["duration"], a["name"]))
        return {
            "at": now, "alerts": alerts,
            "counts": {
                "total": len(alerts),
                "critical": sum(1 for a in alerts if a["severity"] == "critical"),
                "warning": sum(1 for a in alerts if a["severity"] == "warning"),
                "unacked": sum(1 for a in alerts if not a["acked"]),
            },
            "maintenance": [{"name": n, "until": u} for n, u in sorted(maint.items())],
        }
