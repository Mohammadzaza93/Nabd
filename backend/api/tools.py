# -*- coding: utf-8 -*-
"""مسارات «الأدوات السريعة»: Traceroute، فحص المنافذ، إعادة التشغيل عن بُعد.

كل المسارات تعمل على أجهزة الجرد فقط (بالاسم) ولا تقبل عنوان IP حراً،
وإعادة التشغيل تتطلب جلسة مدير + كلمة مرور اللوحة + تأكيداً صريحاً.
"""
from __future__ import annotations

import time

from flask import Blueprint, g, jsonify, request

from backend.core import auth
from backend.services import tools as tools_service


def _device_by_name(devices, lock, name):
    name = str(name or "").strip()
    if not name or len(name) > 120:
        return None
    with lock:
        device = devices.get(name)
        return dict(device) if device else None


def register(app, *, devices, lock, write_guard, config_snapshot,
             get_dash_pw, log=None):
    """يسجّل Blueprint الأدوات ويعيده. كل الاعتماديات تُحقن صراحةً."""
    bp = Blueprint("tools", __name__)

    def _error(message, status=400, **extra):
        payload = {"ok": False, "error": message}
        payload.update(extra)
        return jsonify(payload), status

    @bp.route("/api/tools/info")
    def api_tools_info():
        opts = tools_service.reboot_options(config_snapshot())
        status = tools_service.method_status(opts)
        available = [m for m, reason in status.items() if not reason]
        return jsonify({
            "ok": True,
            "role": getattr(g, "role", "") or "",
            "ports": [{"port": port, "service": tools_service.PORT_SERVICES.get(port, "")}
                      for port in tools_service.DEFAULT_PORTS],
            "traceroute": {"max_hops": tools_service.MAX_TRACE_HOPS},
            "reboot": {
                "enabled": bool(opts.get("enabled")),
                "admin_required": True,
                "methods": list(opts.get("methods") or []),
                "available": available,
                "notes": {m: reason for m, reason in status.items() if reason},
                "cooldown_seconds": opts.get("cooldown_seconds", 0),
            },
        })

    @bp.route("/api/tools/traceroute", methods=["POST"])
    def api_tools_traceroute():
        guard = write_guard()
        if guard:
            return guard
        data = request.get_json(silent=True) or {}
        name = str(data.get("name") or "").strip()
        device = _device_by_name(devices, lock, name)
        if not device:
            return _error("لم أجد الجهاز في الجرد", 404)
        try:
            result = tools_service.traceroute(device.get("ip"))
        except tools_service.ToolError as e:
            return _error(str(e), 400)
        except Exception as e:  # noqa: BLE001 - نريد رسالة واضحة بدل 500
            return _error("تعذر تنفيذ التتبع: " + str(e)[:180], 502)
        payload = {"ok": True, "name": name, "ip": device.get("ip")}
        payload.update(result)
        return jsonify(payload)

    @bp.route("/api/tools/ports", methods=["POST"])
    def api_tools_ports():
        guard = write_guard()
        if guard:
            return guard
        data = request.get_json(silent=True) or {}
        name = str(data.get("name") or "").strip()
        device = _device_by_name(devices, lock, name)
        if not device:
            return _error("لم أجد الجهاز في الجرد", 404)
        try:
            result = tools_service.probe_ports(device.get("ip"))
        except tools_service.ToolError as e:
            return _error(str(e), 400)
        except Exception as e:  # noqa: BLE001
            return _error("تعذر فحص المنافذ: " + str(e)[:180], 502)
        payload = {"ok": True, "name": name, "ip": device.get("ip")}
        payload.update(result)
        return jsonify(payload)

    @bp.route("/api/tools/pathdiag/start", methods=["POST"])
    def api_tools_pathdiag_start():
        guard = write_guard()
        if guard:
            return guard
        data = request.get_json(silent=True) or {}
        name = str(data.get("name") or "").strip()
        device = _device_by_name(devices, lock, name)
        if not device:
            return _error("لم أجد الجهاز في الجرد", 404)
        count = data.get("count", 10)
        try:
            count = int(count)
        except Exception:
            count = 10
        count = max(1, min(count, 20))
        try:
            job_id = tools_service.start_pathdiag(device.get("ip"), count=count)
            job = tools_service.get_pathdiag(job_id) or {"id": job_id}
        except tools_service.ToolError as e:
            return _error(str(e), 400)
        except Exception as e:  # noqa: BLE001
            return _error("تعذر بدء فحص المسار: " + str(e)[:180], 502)
        return jsonify({"ok": True, "name": name, "ip": device.get("ip"), "job": job})

    @bp.route("/api/tools/pathdiag/status")
    def api_tools_pathdiag_status():
        guard = write_guard()
        if guard:
            return guard
        job_id = str(request.args.get("job_id") or request.args.get("id") or "").strip()
        if not job_id:
            return _error("job_id مطلوب", 400)
        job = tools_service.get_pathdiag(job_id)
        if not job:
            return _error("لم أجد جلسة الفحص (انتهت أو غير موجودة)", 404)
        return jsonify({"ok": True, "job": job})

    @bp.route("/api/tools/voice-quality", methods=["POST"])
    def api_tools_voice_quality():
        guard = write_guard()
        if guard:
            return guard
        data = request.get_json(silent=True) or {}
        name = str(data.get("name") or "").strip()
        device = _device_by_name(devices, lock, name)
        if not device:
            return _error("لم أجد الجهاز في الجرد", 404)
        count = data.get("count", 30)
        try:
            count = int(count)
        except Exception:
            count = 30
        count = max(10, min(count, 60))
        try:
            result = tools_service.voice_quality_probe(device.get("ip"), count=count)
        except tools_service.ToolError as e:
            return _error(str(e), 400)
        except Exception as e:
            return _error("تعذر فحص جودة الاتصال: " + str(e)[:180], 502)
        payload = {"ok": True, "name": name, "ip": device.get("ip")}
        payload.update(result)
        return jsonify(payload)

    @bp.route("/api/tools/wol", methods=["POST"])
    def api_tools_wol():
        guard = write_guard()
        if guard:
            return guard
        data = request.get_json(silent=True) or {}
        name = str(data.get("name") or "").strip()
        device = _device_by_name(devices, lock, name)
        if not device:
            return _error("لم أجد الجهاز في الجرد", 404)
        mac = str(data.get("mac") or device.get("mac") or "").strip()
        if not mac:
            return _error("لا يوجد MAC لهذا الجهاز. أضف عنوان MAC أولاً.", 400)
        try:
            result = tools_service.wake_on_lan(mac)
        except tools_service.ToolError as e:
            return _error(str(e), 400)
        except Exception as e:
            return _error("تعذر إرسال حزمة WoL: " + str(e)[:180], 502)
        if log:
            try:
                log(f"WoL sent: {name} ({mac})")
            except Exception:
                pass
        return jsonify({"ok": True, "name": name, "mac": result.get("mac"), "sent": result.get("sent")})

    @bp.route("/api/tools/reboot", methods=["POST"])
    def api_tools_reboot():
        guard = write_guard()
        if guard:
            return guard
        if getattr(g, "role", None) != auth.ADMIN:
            return _error("إعادة التشغيل متاحة للمدير فقط", 403)

        data = request.get_json(silent=True) or {}
        name = str(data.get("name") or "").strip()
        device = _device_by_name(devices, lock, name)
        if not device:
            return _error("لم أجد الجهاز في الجرد", 404)

        admin_password = str(get_dash_pw() or "")
        if not admin_password:
            return _error("عيّن كلمة مرور للوحة أولاً — التأكيد بكلمة المرور إلزامي", 409)
        if auth.role_for(str(data.get("password") or ""), admin_password, "", "") != auth.ADMIN:
            return _error("كلمة مرور المدير غير صحيحة", 403)

        opts = tools_service.reboot_options(config_snapshot())
        if not opts.get("enabled"):
            return _error("إعادة التشغيل عن بُعد غير مفعّلة في الإعدادات", 409)
        method = str(data.get("method") or "").strip().lower()
        if method not in opts.get("methods", []):
            return _error("طريقة إعادة التشغيل غير مسموحة", 400)
        reason = tools_service.method_status(opts).get(method)
        if reason:
            return _error(reason, 409)

        remaining = tools_service.cooldown_remaining(name, opts.get("cooldown_seconds", 0))
        if remaining:
            return _error(
                f"تم إرسال أمر إعادة تشغيل لهذا الجهاز مؤخراً — انتظر {remaining} ثانية",
                429, retry_after=remaining)

        try:
            result = tools_service.perform_reboot(device, method, opts)
        except tools_service.ToolError as e:
            return _error(str(e), 502)
        except Exception as e:  # noqa: BLE001
            return _error("تعذر إرسال أمر إعادة التشغيل: " + str(e)[:180], 502)

        tools_service.mark_reboot(name)
        if log:
            try:
                log(f"إعادة تشغيل عن بُعد: {name} ({device.get('ip')}) عبر {method}")
            except Exception:
                pass
        payload = {"ok": True, "name": name, "ip": device.get("ip"), "at": time.time()}
        payload.update(result)
        return jsonify(payload)

    app.register_blueprint(bp)
    return bp
