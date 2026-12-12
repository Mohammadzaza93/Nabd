# -*- coding: utf-8 -*-
"""مسارات إدارة devices (إضافة/تعديل/حذف).

خطوة ضمن تفكيك nabd.py (المرحلة 2). تستقبل جميع الدوال (add_device، update_device،
delete_device) كتبعياتirak injected بدلاً من الاستدعاء المباشر للمتغيرات العالمية.
"""
from __future__ import annotations

import time

from flask import Blueprint, g, jsonify, request



def register(app, *, db_exec, add_device, delete_device, update_device,
             write_guard, log_event, log, bump_status, lock=None, devs=None):
    """يسجّل مسارات إدارة devices ويعيد الـ Blueprint.

    add_device(json) -> dict: يضيف Device ويعيد بياناته.
    delete_device(name) -> bool: يحذف Device ويعيد True عند النجاح.
    update_device(old_name, json) -> dict: يعدل Device ويعيد بياناته.
    """
    bp = Blueprint("devices", __name__)

    @bp.route("/api/devices", methods=["GET"])
    def api_list_devices():
        blocked = write_guard()
        if blocked:
            return blocked
        if lock is None or devs is None:
            return jsonify({"ok": False, "error": "Lock/devices not injected"}), 500
        with lock:
            items = [dict(d) for d in devs.values()]
        # Remove snmp_community from the response (kept in CSV only)
        for d in items:
            d.pop("snmp_community", None)
        return jsonify({"ok": True, "devices": items})

    @bp.route("/api/devices", methods=["POST"])
    def api_add_device():
        blocked = write_guard()
        if blocked:
            return blocked
        try:
            row = add_device(request.get_json(silent=True) or {})
        except ValueError as e:
            return jsonify({"ok": False, "error": str(e)}), 400
        except Exception as e:
            log(f"خطأ في إضافة Device: {e}")
            return jsonify({"ok": False, "error": "تعذر حفظ الجهاز"}), 500
        log(f"أُضيف Device من اللوحة: {row['name']} ({row['ip']})")
        bump_status()
        return jsonify({"ok": True, "device": row})

    @bp.route("/api/devices/<name>", methods=["PUT", "DELETE"])
    def api_change_device(name):
        blocked = write_guard()
        if blocked:
            return blocked
        try:
            if request.method == "DELETE":
                deleted = delete_device(name)
                if not deleted:
                    return jsonify({"ok": False, "error": "لم أجد الجهاز"}), 404
                log(f"حُذف Device من اللوحة: {name}")
                bump_status()
                return jsonify({"ok": True})
            row = update_device(name, request.get_json(silent=True) or {})
        except ValueError as e:
            return jsonify({"ok": False, "error": str(e)}), 400
        except Exception as e:
            log(f"خطأ في تعديل Device: {e}")
            return jsonify({"ok": False, "error": "تعذر حفظ التعديل"}), 500
        # إزالة حقل snmp_community من الرد (يُحتفظ به في CSV وحده)
        row = {k: v for k, v in row.items() if k != "snmp_community"}
        log(f"عُدّل Device من اللوحة: {name} → {row['name']} ({row['ip']})")
        bump_status()
        return jsonify({"ok": True, "device": row})

    @bp.route("/api/devices/<name>/notes", methods=["GET"])
    def api_device_notes(name):
        name = str(name or '').strip()
        if not name:
            return jsonify({"ok": False, "error": "اسم الجهاز مطلوب"}), 400
        rows = db_exec(
            "SELECT id, ts, name, ip, kind, note, author FROM device_notes WHERE name=? ORDER BY id DESC LIMIT 100",
            (name,)
        ) or []
        items = []
        for r in rows:
            items.append({
                "id": r[0], "ts": r[1], "name": r[2], "ip": r[3], "kind": r[4] or "note",
                "note": r[5] or "", "author": r[6] or "",
            })
        return jsonify({"ok": True, "name": name, "notes": items})

    @bp.route("/api/devices/<name>/notes", methods=["POST"])
    def api_device_notes_add(name):
        blocked = write_guard()
        if blocked:
            return blocked
        name = str(name or '').strip()
        if not name:
            return jsonify({"ok": False, "error": "اسم الجهاز مطلوب"}), 400
        data = request.get_json(silent=True) or {}
        note = str(data.get("note") or "").strip()
        kind = str(data.get("kind") or "note").strip().lower() or "note"
        if kind not in ("note", "maintenance", "location", "credential", "other"):
            kind = "note"
        if not note:
            return jsonify({"ok": False, "error": "اكتب الملاحظة أولاً"}), 400
        if len(note) > 2000:
            return jsonify({"ok": False, "error": "الملاحظة طويلة جداً"}), 400
        ip = ""
        if lock is not None and devs is not None:
            with lock:
                d = devs.get(name)
                if d:
                    ip = str(d.get("ip") or "")
        author = str(getattr(g, "user", "") or getattr(g, "role", "") or "admin")
        ts = time.time()
        db_exec("INSERT INTO device_notes(ts,name,ip,kind,note,author) VALUES(?,?,?,?,?,?)",
                (ts, name, ip, kind, note, author))
        log(f"device note added: {name} ({kind})")
        return jsonify({"ok": True})

    @bp.route("/api/devices/<name>/notes/<int:note_id>", methods=["DELETE"])
    def api_device_notes_delete(name, note_id):
        blocked = write_guard()
        if blocked:
            return blocked
        name = str(name or '').strip()
        db_exec("DELETE FROM device_notes WHERE id=? AND name=?", (int(note_id), name))
        return jsonify({"ok": True})

    app.register_blueprint(bp)
    return bp
