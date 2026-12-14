# -*- coding: utf-8 -*-
"""مسارات الفحص والاكتشاف التلقائي (scan) — انتقلت من nabd.py (Batch F).

تستدعي نفس دوال الفحص والاكتشاف (start_scan_async، run_discovery، ...) مع حقن
الحالة المشتركة (SCAN_STATE/SCAN_LOCK/DISCOVER_LOCK) وDISC_ON كدالة GET.
"""
from __future__ import annotations

import time

from flask import Blueprint, jsonify, request


def register(app, *, _write_guard, start_scan_async, add_scan_candidates,
             log_event, notify, log, bump_status, _discover_missing,
             run_discovery, SCAN_LOCK, SCAN_STATE, DISCOVER_LOCK, get_disc_on):
    """سجّل مسارات الفحص والاكتشاف ويعيد الـ Blueprint."""
    bp = Blueprint("scan", __name__)

    @bp.route("/api/scan/start", methods=["POST"])
    def api_scan_start():
        guard = _write_guard()
        if guard:
            return guard
        try:
            start_scan_async()
        except RuntimeError as e:
            return jsonify({"ok": False, "error": str(e)}), 409
        return jsonify({"ok": True, "message": "بدأ فحص الشبكة"})


    @bp.route("/api/scan/status")
    def api_scan_status():
        with SCAN_LOCK:
            state = {k: v for k, v in SCAN_STATE.items() if k != "results"}
            state["results"] = list(SCAN_STATE["results"])
        return jsonify(state)


    @bp.route("/api/scan/add", methods=["POST"])
    def api_scan_add():
        guard = _write_guard()
        if guard:
            return guard
        data = request.get_json(silent=True) or {}
        with SCAN_LOCK:
            results = list(SCAN_STATE["results"])
        if data.get("all"):
            chosen = [r for r in results if not r.get("known")]
        else:
            wanted = {str(x) for x in (data.get("ips") or [])}
            chosen = [r for r in results if r.get("ip") in wanted]
        added, skipped, changes = add_scan_candidates(chosen)
        if added:
            for x in added:
                log_event(time.time(), x["name"], x["ip"], "new_device")
            notify(f"🆕 أُضيف {len(added)} جهاز من فحص الشبكة إلى المراقبة\n"
                   + "، ".join(f"{x['name']} ({x['ip']})" for x in added[:10]),
                   "new_device")
        for ch in changes:
            log_event(time.time(), ch["name"], ch["new_ip"], "ip_change")
        if changes:
            notify("🔄 تغيّر عنوان IP لـ " + str(len(changes)) + " جهاز\n" +
                   "، ".join(f"{x['name']}: {x['old_ip']} ← {x['new_ip']}" for x in changes[:10]),
                   "new_device")
        return jsonify({"ok": True, "added": added, "skipped": skipped, "changes": changes})


    @bp.route("/api/discover", methods=["POST"])
    def api_discover_now():
        guard = _write_guard()
        if guard:
            return guard
        if not get_disc_on():
            return jsonify({"ok": False,
                            "error": "أكمل عنوان الراوتر ومستخدمه وكلمة مروره في الإعدادات أولاً",
                            "missing": _discover_missing()}), 400
        if not DISCOVER_LOCK.acquire(False):
            return jsonify({"ok": False, "error": "الاكتشاف قيد التنفيذ بالفعل"}), 409
        try:
            new = run_discovery(live=True)
        except Exception as e:
            log(f"فشل الاكتشاف من اللوحة: {e}")
            return jsonify({"ok": False, "error": f"فشل الاكتشاف: {e}"}), 502
        finally:
            DISCOVER_LOCK.release()
        if new:
            for x in new:
                log_event(time.time(), x["name"], x["ip"], "new_device")
            notify(f"🆕 اكتُشف {len(new)} جهاز من الراوتر وأُضيف للمراقبة\n"
                   + "، ".join(f"{x['name']} ({x['ip']})" for x in new[:10]), "new_device")
        bump_status()
        return jsonify({"ok": True, "new": new})

    app.register_blueprint(bp)
    return bp
