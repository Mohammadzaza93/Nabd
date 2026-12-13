# -*- coding: utf-8 -*-
"""مسارات فحص المنافذ واستعلام SNMP (snmp) — انتقلت من nabd.py (Batch G).

تجميع مسارات اختبار الجهاز وقراءة SNMP. SNMP/SNMP_ON متغيّران وقت التشغيل
لذلك يُمرران كدوال GET. check_ports معرّفة بعد تسجيل الـ Blueprint في nabd.py
لذلك تُمرر كغلاف مؤجّل.
"""
from __future__ import annotations

import time

from flask import Blueprint, jsonify, request

from backend.config import _as_int, _as_range


def register(app, *, DEVS, LOCK, RUNTIME, SYS_OIDS, SAMPLE_RANGES, db_exec, log,
             _write_guard, ping, poll_device, poll_all, snmp_history,
             snmp_snapshot, valid_ip, _detect_vendor, _num, _read_cpu,
             _read_interfaces, _read_memory, _read_optical, _read_wifi,
             _snmp_credentials, check_ports, SNMPClient, SNMPError,
             get_snmp, get_snmp_on):
    """سجّل مسارات فحص الأجهزة وSNMP ويعيد الـ Blueprint."""
    bp = Blueprint("snmp", __name__)

    @bp.route("/api/device/<name>/ports", methods=["POST"])
    def api_device_ports(name):
        guard = _write_guard()
        if guard:
            return guard
        with LOCK:
            dev = DEVS.get(name)
            ip = dev["ip"] if dev else None
        if not ip:
            return jsonify({"ok": False, "error": "لم أجد الجهاز"}), 404
        opened = check_ports(ip)
        with LOCK:
            if name in DEVS:
                DEVS[name]["ports"] = opened
                DEVS[name]["ports_at"] = time.time()
        return jsonify({"ok": True, "ports": opened, "checked": time.time()})


    @bp.route("/api/devices/<name>/test", methods=["POST"])
    def api_device_test(name):
        guard = _write_guard()
        if guard:
            return guard
        with LOCK:
            dev = DEVS.get(name)
            if not dev:
                return jsonify({"ok": False, "error": "لم أجد الجهاز"}), 404
            ip = dev["ip"]
        data = request.get_json(silent=True) or {}
        t0 = time.time()
        up, rtt = ping(ip)
        result = {
            "ok": True, "name": name, "ip": ip,
            "ping": {"up": bool(up), "rtt": rtt, "elapsed_ms": round((time.time() - t0) * 1000, 1)},
            "at": time.time(),
        }
        if data.get("snmp") and get_snmp_on():
            try:
                snmp_res = poll_device(name, force=True)
                result["snmp"] = {"ok": bool(snmp_res.get("ok")), "error": snmp_res.get("error", "")}
                state = snmp_snapshot(name)
                if state:
                    result["snmp"]["summary"] = state.get("summary")
                    result["snmp"]["at"] = state.get("at")
                    result["snmp"]["sys"] = state.get("sys")
            except Exception as e:
                result["snmp"] = {"ok": False, "error": str(e)[:200]}
        if data.get("ports"):
            try:
                result["ports"] = check_ports(ip)
            except Exception as e:
                result["ports_error"] = str(e)[:200]
        return jsonify(result)


    @bp.route("/api/snmp/device/<name>")
    def api_snmp_device(name):
        state = snmp_snapshot(name)
        if not state:
            return jsonify({"ok": False, "pending": True, "error_code": "no_data",
                            "error": "لم يُستعلم هذا الجهاز عبر SNMP بعد"})
        state["history"] = snmp_history(name)
        state["ok"] = bool(state.get("ok"))
        state["error"] = state.get("error") or ""
        return jsonify(state)


    @bp.route("/api/snmp/sensors/<name>")
    def api_snmp_sensors(name):
        rng = request.args.get("range", "24h")
        if rng not in SAMPLE_RANGES:
            return jsonify({"ok": False, "error": "مدة غير صالحة"}), 400
        wanted = request.args.get("sensor", "").strip()[:40]
        with LOCK:
            dev = DEVS.get(name)
        if not dev:
            return jsonify({"ok": False, "error": "لم أجد الجهاز"}), 404
        defs = (dev.get("limits") or {}).get("sensors") or []
        if wanted:
            defs = [s for s in defs if s["name"] == wanted]
        with RUNTIME.snmp_lock:
            state = RUNTIME.snmp_state.get(name) or {}
            latest = ({r["name"]: r for r in (state.get("sensors") or [])}
                      if state.get("ok") else {})

        seconds = SAMPLE_RANGES[rng]
        step = max(60, int(seconds / 240))
        since = time.time() - seconds
        sensors = []

        def sensor_rows(sql, args):
            try:
                return db_exec(sql, args)
            except Exception as e:
                log(f"تعذر قراءة سجل المستشعرات: {e}")
                return []

        for cfg in defs:
            item = dict(cfg)
            row = latest.get(cfg["name"]) or {}
            item["value"] = row.get("value")
            item["state"] = row.get("state") or "unknown"
            item["at"] = row.get("at") or state.get("at")
            if item["value"] is None:
                last = sensor_rows(
                    "SELECT ts,value,state FROM sensor_samples "
                    "WHERE name=? AND sensor=? ORDER BY ts DESC LIMIT 1",
                    (name, cfg["name"]))
                if last:
                    item["at"], item["value"], item["state"] = last[0], last[1], last[2] or "unknown"
            points = sensor_rows(
                """SELECT CAST(ts/? AS INTEGER)*?, AVG(value),
                      MAX(CASE state WHEN 'critical' THEN 2 WHEN 'warning' THEN 1
                                     WHEN 'ok' THEN 0 ELSE 3 END)
               FROM sensor_samples WHERE name=? AND sensor=? AND ts>=?
               GROUP BY 1 ORDER BY 1""",
                (step, step, name, cfg["name"], since))
            item["history"] = [[int(r[0]), None if r[1] is None else round(r[1], 3),
                                int(r[2] or 0)] for r in points]
            sensors.append(item)
        return jsonify({"name": name, "range": rng, "step": step, "since": since,
                        "at": time.time(), "sensors": sensors,
                        "snmp_at": state.get("at")})


    @bp.route("/api/snmp/poll", methods=["POST"])
    def api_snmp_poll():
        guard = _write_guard()
        if guard:
            return guard
        data = request.get_json(silent=True) or {}
        name = str(data.get("name") or "").strip()
        if name:
            result = poll_device(name)
            if not result.get("ok") and result.get("error") == "لم أجد الجهاز":
                return jsonify({"ok": False, "error": result["error"]}), 404
            return jsonify({"ok": bool(result.get("ok")), "result": result,
                            "error": result.get("error") or ""})
        result = poll_all(force=True)
        if not result.get("ok"):
            return jsonify(result), 409
        return jsonify(result)


    @bp.route("/api/snmp/test", methods=["POST"])
    def api_snmp_test():
        guard = _write_guard()
        if guard:
            return guard
        data = request.get_json(silent=True) or {}
        with LOCK:
            dev = DEVS.get(str(data.get("name") or "").strip())
            dev = dict(dev) if dev else None
        if dev:
            ip = dev["ip"]
            community, port, timeout, retries = _snmp_credentials(dev)
            profile = dev.get("profile", "auto")
        else:
            ip = str(data.get("ip") or "").strip()
            community = str(data.get("community") or get_snmp().get("community") or "public").strip()
            port = _as_int(data.get("port", get_snmp().get("port", 161)), 161, 1)
            timeout = _as_range(get_snmp().get("timeout", 1.5), 1.5, 0.2, 15)
            retries = _as_int(get_snmp().get("retries", 1), 1, 0)
            profile = str(data.get("profile") or "auto")
        if not valid_ip(ip):
            return jsonify({"ok": False, "error": "عنوان IP غير صالح"}), 400
        started = time.time()
        try:
            _snmp_cfg = get_snmp() or {}
            client = SNMPClient(ip, community, port=port, timeout=timeout, retries=retries,
                                require_v3=bool(_snmp_cfg.get("require_v3", False)),
                                allow_v2c=bool(_snmp_cfg.get("allow_v2c_fallback", True)))
            vals = client.get(list(SYS_OIDS.values()))
            descr = vals.get(SYS_OIDS["descr"])
            obj = vals.get(SYS_OIDS["objectid"])
            vendor = _detect_vendor(descr, obj, profile)
            cpu = _read_cpu(client, vendor)
            mem = _read_memory(client)
            ifaces, _prev, _in, _out = _read_interfaces(client, {}, time.time())
            sfp = _read_optical(client, vendor)
            wifi = _read_wifi(client, vendor)
            client.close()
            return jsonify({
                "ok": True, "ip": ip, "vendor": vendor,
                "sys": {"descr": str(descr or ""), "name": str(vals.get(SYS_OIDS["name"]) or ""),
                        "objectid": str(obj or ""),
                        "uptime": round((_num(vals.get(SYS_OIDS["uptime"])) or 0) / 100)},
                "cpu": cpu, "mem": mem,
                "counts": {"interfaces": len(ifaces), "sfp": len(sfp), "wifi": len(wifi)},
                "elapsed": round(time.time() - started, 2),
            })
        except (SNMPError, OSError) as e:
            return jsonify({"ok": False, "error": str(e) or "لا استجابة SNMP"}), 502

    app.register_blueprint(bp)
    return bp
