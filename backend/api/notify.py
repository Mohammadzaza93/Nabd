# -*- coding: utf-8 -*-
"""مسارات اختبار الإشعارات (notify) — انتقلت من nabd.py (Batch E).

اختبار تيليجرام وWebhook وجلب المحادثات والبريد التجريبي. القيم المتغيّرة وقت
التشغيل (CHATS، TG_ON، TOKEN، EMAIL) تُمرر كدوال GET.
"""
from __future__ import annotations

import requests
from flask import Blueprint, jsonify, request


def register(app, *, _write_guard, now_str, tg_send, webhook_ready,
             webhook_send, email_send, get_chats, get_tg_on, get_token,
             get_email, chat_send=None):
    """سجّل مسارات اختبار الإشعارات ويعيد الـ Blueprint."""
    bp = Blueprint("notify", __name__)

    @bp.route("/api/telegram/test", methods=["POST"])
    def api_tg_test():
        guard = _write_guard()
        if guard:
            return guard
        if not get_tg_on():
            return jsonify({"ok": False, "error": "أضف توكن البوت وchat_id أولاً"}), 400
        results = []
        for chat in get_chats():
            results.append({"chat": chat,
                            "result": tg_send(chat, f"💓 نبض: رسالة تجريبية ناجحة\nالوقت: {now_str()}")})
        return jsonify({"ok": all(r["result"] == "ok" for r in results), "results": results})


    @bp.route("/api/webhook/test", methods=["POST"])
    def api_webhook_test():
        guard = _write_guard()
        if guard:
            return guard
        data = request.get_json(silent=True) or {}
        url = str(data.get("url") or "").strip() or None
        secret = data.get("secret") if "secret" in data else None
        if url is None and not webhook_ready():
            return jsonify({"ok": False, "error": "اكتب رابط Webhook واحفظ الإعدادات أولاً"}), 400
        result = webhook_send("💓 نبض: إشعار Webhook تجريبي ناجح\nالوقت: " + now_str(),
                              "daily_report", url=url, secret=secret)
        if result != "ok":
            return jsonify({"ok": False, "error": result}), 502
        return jsonify({"ok": True, "message": "وصل الإشعار التجريبي بنجاح"})


    @bp.route("/api/whatsapp/test", methods=["POST"])
    def api_whatsapp_test():
        guard = _write_guard()
        if guard:
            return guard
        data = request.get_json(silent=True) or {}
        url = str(data.get("url") or "").strip() or None
        if chat_send is None:
            return jsonify({"ok": False, "error": "قناة واتساب غير متاحة"}), 501
        result = chat_send("💓 نبض: إشعار واتساب تجريبي ناجح\nالوقت: " + now_str(),
                           "whatsapp", url=url)
        if result != "ok":
            return jsonify({"ok": False, "error": result}), 502
        return jsonify({"ok": True, "message": "وصل إشعار واتساب التجريبي بنجاح"})


    @bp.route("/api/telegram/chats", methods=["POST"])
    def api_tg_chats():
        guard = _write_guard()
        if guard:
            return guard
        token = str(get_token() or "").strip()
        if not token or token.startswith("PUT_"):
            return jsonify({"ok": False, "error": "ضع توكن البوت أولاً"}), 400
        try:
            r = requests.get(f"https://api.telegram.org/bot{token}/getUpdates", timeout=20).json()
        except Exception as e:
            return jsonify({"ok": False, "error": f"تعذر الاتصال بتيليجرام: {e}"}), 502
        if not r.get("ok"):
            return jsonify({"ok": False,
                            "error": str(r.get("description") or "رفض تيليجرام التوكن")}), 400
        seen = {}
        for update in r.get("result", []):
            m = (update.get("message") or update.get("channel_post")
                 or update.get("my_chat_member") or {})
            chat = m.get("chat")
            if chat:
                seen[str(chat["id"])] = (chat.get("title") or chat.get("username")
                                         or chat.get("first_name") or "")
        chats = [{"id": cid, "title": title} for cid, title in seen.items()]
        return jsonify({"ok": True, "chats": chats})



    @bp.route("/api/email/test", methods=["POST"])
    def api_email_test():
        guard = _write_guard()
        if guard:
            return guard
        if not get_email().get("enabled"):
            return jsonify({"ok": False, "error": "شغّل البريد واحفظ إعدادات SMTP أولاً"}), 400
        err = email_send("نبض — رسالة تجريبية",
                         f"💓 رسالة تجريبية من نبض\nالوقت: {now_str()}\n"
                         f"إن وصلتك هذه الرسالة فإعداد البريد يعمل.")
        if err:
            return jsonify({"ok": False, "error": err}), 502
        return jsonify({"ok": True, "message": "أُرسلت الرسالة التجريبية"})

    app.register_blueprint(bp)
    return bp
