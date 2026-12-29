# -*- coding: utf-8 -*-
"""مسارات المتصلين اللاسلكيين (clients) — انتقلت من nabd.py (Batch D).

قراءة نقاط الوصول ومن يتصل بها وتسمية الأجهزة. SNMP/SNMP_ON متغيّرا القيمة
وقت التشغيل لذلك يُمرران كدوال GET، وبقية الحالة تُحقن مباشرة.
"""
from __future__ import annotations

import json
import re
import time

from flask import Blueprint, jsonify, request

from backend.config import _as_int


AP_KINDS = {"wifi", "ap", "ubiquiti", "ubnt", "wireless"}


def register(app, *, DEVS, LOCK, RUNTIME, WIFI_LOCK, mac_directory,
             mac_labels, norm_mac, db_exec, log, _write_guard, LEFT_AFTER,
             get_snmp, get_snmp_on):
    """سجّل مسارات المتصلين ويعيد الـ Blueprint."""
    bp = Blueprint("clients", __name__)

    @bp.route("/api/clients")
    def api_clients():
        """كل نقطة وصول ومن يتصل بها: لاسلكياً عبر SNMP، وسلكياً من تبعية الأجهزة."""
        now = time.time()
        with LOCK:
            devs = {n: dict(d) for n, d in DEVS.items()}
        with RUNTIME.snmp_lock:
            states = {n: {k: s.get(k) for k in ("ok", "at", "error", "vendor")}
                      for n, s in RUNTIME.snmp_state.items()}
        try:
            rows = db_exec("SELECT ap,mac,ip,name,first_seen,since,last_seen,missed,details "
                           "FROM wifi_clients")
            labels = mac_labels()
        except Exception as e:
            return jsonify({"ok": False, "error": str(e)}), 500
        directory = mac_directory()
        by_ip = {d["ip"]: d for d in devs.values()}
        interval = _as_int(get_snmp().get("poll_seconds", 60), 60, 10)
        aps = {n for n, d in devs.items() if (d.get("kind") or "").lower() in AP_KINDS}
        aps |= {r[0] for r in rows if r[0] in devs}

        def readable(ap):
            st = states.get(ap) or {}
            return (devs[ap]["eff"] == "up" and bool(st.get("ok"))
                    and now - (st.get("at") or 0) <= interval * 3 + 30)

        live = {mac for ap, mac, *_r, missed, _d in rows
                if ap in devs and missed < LEFT_AFTER and readable(ap)}
        clients = {ap: [] for ap in aps}
        for ap, mac, ip, label, first, since, last, missed, details in rows:
            if ap not in aps:
                continue
            here = readable(ap) and missed < LEFT_AFTER
            if not here and mac in live:
                continue            # انتقل إلى نقطة أخرى ويظهر هناك
            try:
                info = json.loads(details or "{}")
            except ValueError:
                info = {}
            known = directory.get(mac) or {}
            ip = ip or known.get("ip") or ""
            monitored = by_ip.get(ip)
            signal = info.get("signal")
            if not readable(ap):
                status = "unknown"
            elif missed >= LEFT_AFTER:
                status = "left"
            elif isinstance(signal, (int, float)) and signal < -75:
                status = "weak"
            else:
                status = "connected"
            try:
                random_mac = bool(int(mac[:2], 16) & 2)
            except ValueError:
                random_mac = False
            label_set, is_known = labels.get(mac, ("", False))
            clients[ap].append({
                **info, "mac": mac, "ip": ip, "link": "wireless", "status": status,
                "name": label_set or (monitored or {}).get("name") or known.get("name") or label or "",
                "label": label_set, "known": is_known or bool(monitored),
                "device": (monitored or {}).get("name") or "",
                "ping": (monitored or {}).get("eff") or "",
                "random_mac": random_mac,
                "first_seen": first, "since": since, "last_seen": last,
                "source": str(info.get("source") or "snmp"),
            })
        # أجهزة مراقَبة تتبع النقطة ولم تظهر ضمن المتصلين لاسلكياً (سلكية عادة)
        for ap in aps:
            existing = clients[ap]
            listed_names = {str(c.get("name") or "") for c in existing}
            listed_names |= {str(c.get("device") or "") for c in existing}
            listed_names.discard("")
            listed_ips = {str(c.get("ip") or "").strip() for c in existing if str(c.get("ip") or "").strip()}
            listed_macs = {str(c.get("mac") or "").lower() for c in existing if str(c.get("mac") or "").strip()}
            for d in devs.values():
                d_name = str(d.get("name") or "")
                d_ip = str(d.get("ip") or "").strip()
                d_mac = str(d.get("mac") or "").lower()
                if d["parent"] != ap or not d_name:
                    continue
                if d_name in listed_names:
                    continue
                if d_ip and d_ip in listed_ips:
                    continue
                if d_mac and d_mac in listed_macs:
                    continue
                clients[ap].append({
                    "name": d["name"], "device": d["name"], "ip": d["ip"], "mac": d_mac or "",
                    "link": "child", "known": True, "ping": d["eff"], "since": d["since"], "rtt": d["rtt"],
                    "status": {"up": "connected", "down": "left"}.get(d["eff"], "unknown"),
                    "port": d.get("parent_port") or "",
                    "source": "parent",
                })
        order = {"weak": 0, "connected": 1, "unknown": 2, "left": 3}
        out = []
        for ap in sorted(aps, key=lambda n: (devs[n]["eff"] == "up", n)):
            d, st = devs[ap], states.get(ap) or {}
            items = sorted(clients[ap], key=lambda c: (order[c["status"]], c["name"] or c["mac"]))
            has_clients = bool(items)
            note = ""
            if not get_snmp_on():
                note = "SNMP متوقف. فعّله من الإعدادات لقراءة المتصلين."
            elif d["eff"] != "up":
                note = "النقطة لا تستجيب، فلا يمكن التحقق من المتصلين بها. المعروض آخر ما قُرئ."
            elif not st.get("at"):
                note = "بانتظار أول قراءة SNMP."
            elif not st.get("ok"):
                note = "تعذرت قراءة SNMP: " + (st.get("error") or "لا استجابة")
            elif not has_clients:
                note = ("هذه النقطة لا توفر جدول العملاء عبر SNMP؛ المعروض: 0. "
                        "لإظهار العملاء: اضبط discover.router على راوتر MikroTik مع DHCP/ARP/RouterOS API، "
                        "واربط الأجهزة بالـAP عبر parent، أو أضف Ruijie/Reyee Controller/Cloud API أو مصدر العملاء. "
                        "النقاط Ruijie/RAP عبر SNMP وحدها لا توفر قائمة العملاء.")
            out.append({"name": ap, "ip": d["ip"], "eff": d["eff"], "read_at": st.get("at"),
                        "note": note, "clients": items})
        sources = {}
        try:
            sources = {k: dict(v) for k, v in
                       (getattr(RUNTIME, "source_health", {}) or {}).items()}
        except Exception:
            sources = {}
        return jsonify({"ok": True, "now": now, "aps": out, "sources": sources})


    @bp.route("/api/clients/label", methods=["POST"])
    def api_clients_label():
        """تسمية جهاز أو تعليمه معروفاً. بلا mac مع all=true: كل المتصلين معروفون."""
        guard = _write_guard()
        if guard:
            return guard
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return jsonify({"ok": False, "error": "بيانات غير صالحة"}), 400
        try:
            with WIFI_LOCK:
                if data.get("all") is True:
                    db_exec("UPDATE known_macs SET known=1")
                    return jsonify({"ok": True})
                mac = norm_mac(data.get("mac"))
                if not re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", mac):
                    return jsonify({"ok": False, "error": "عنوان MAC غير صالح"}), 400
                label = " ".join(str(data.get("label") or "").split())[:64]
                known = 1 if (data.get("known") or label) else 0
                if db_exec("SELECT mac FROM known_macs WHERE mac=?", (mac,)):
                    db_exec("UPDATE known_macs SET label=?, known=? WHERE mac=?", (label, known, mac))
                else:
                    db_exec("INSERT INTO known_macs(mac,label,known,first_seen) VALUES (?,?,?,?)",
                            (mac, label, known, time.time()))
        except Exception as e:
            log(f"تعذر حفظ اسم الجهاز: {e}")
            return jsonify({"ok": False, "error": "تعذر الحفظ"}), 500
        return jsonify({"ok": True})

    app.register_blueprint(bp)
    return bp
