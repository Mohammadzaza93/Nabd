# -*- coding: utf-8 -*-
"""صندوق صادر دائم للإشعارات (notification outbox).

كل تسليمة (قناة × وجهة) صف في ``notification_outbox`` ينجو من إعادة
التشغيل، بدل طوابير ذاكرة تضيع عند الانقطاع. لا تُخزَّن أسرار هنا:
لا روابط Webhook/Slack ولا توكنات؛ تُحلّ من الإعدادات لحظة الإرسال،
و``destination`` تحمل chat_id لتيليجرام فقط.

التسليم at-least-once: انهيار بين الإرسال وتسجيل النجاح قد يكرر رسالة
واحدة؛ للويبهوك/SMS/البريد مفتاح idempotency ثابت عبر المحاولات.
"""
from __future__ import annotations

import random
import time
import uuid

MAX_ATTEMPTS = 10
MAX_AGE_SECONDS = 24 * 3600
LEASE_SECONDS = 120
_BASE_DELAY = {"telegram": 5, "email": 15, "webhook": 10,
               "slack": 10, "teams": 10, "sms": 10}
_MAX_DELAY = 1800
_MAX_RETRY_AFTER = 3600

_COLUMNS = ("id", "event_id", "channel", "destination", "kind", "text",
            "status", "attempts", "next_attempt_at", "lease_until",
            "created_at", "updated_at", "sent_at", "last_status", "last_error")


def new_delivery(event_id, channel, text, kind=None, destination=""):
    now = time.time()
    return {
        "id": uuid.uuid4().hex,
        "event_id": str(event_id),
        "channel": channel,
        "destination": str(destination or ""),
        "kind": str(kind or "info")[:64],
        "text": str(text),
        "status": "pending",
        "attempts": 0,
        "next_attempt_at": now,
        "lease_until": None,
        "created_at": now,
        "updated_at": now,
        "sent_at": None,
        "last_status": None,
        "last_error": None,
    }


class NotificationOutbox:
    """يغلّف قاعدة البيانات (query/execute) بلا استيرادها مباشرة."""

    def __init__(self, get_database, *, caps=None, log=None):
        self._get_database = get_database
        self._caps = dict(caps or {})
        self._log = log or (lambda _msg: None)

    def _db(self):
        return self._get_database()

    def enqueue(self, deliveries):
        """يُدخل التسليمات؛ يعيد عدد المُدخل فعلاً.

        عند تجاوز سقف القناة يُوسم أقدم pending بـdropped (مرئي وقابل
        للعدّ) بدل الحذف الصامت الذي كان يحدث في طوابير الذاكرة.
        """
        db = self._db()
        inserted = 0
        for d in deliveries:
            cap = self._caps.get(d["channel"])
            if cap:
                rows = db.query(
                    "SELECT COUNT(*) FROM notification_outbox "
                    "WHERE channel=? AND status IN ('pending','sending')",
                    (d["channel"],))
                pending = int((rows or [[0]])[0][0] or 0)
                while pending >= cap:
                    oldest = db.query(
                        "SELECT id FROM notification_outbox "
                        "WHERE channel=? AND status='pending' "
                        "ORDER BY created_at LIMIT 1", (d["channel"],))
                    if not oldest:
                        break
                    db.execute(
                        "UPDATE notification_outbox SET status='dropped', "
                        "last_error='overflow_oldest', updated_at=? WHERE id=?",
                        (time.time(), oldest[0][0]))
                    self._log(f"إشعار {d['channel']} أُسقط لفائض الطابور "
                              f"(الأقدم) — سُجّل dropped في outbox")
                    pending -= 1
            inserted += db.execute(
                "INSERT INTO notification_outbox(" + ",".join(_COLUMNS) + ") "
                "VALUES (" + ",".join("?" * len(_COLUMNS)) + ") "
                "ON CONFLICT(event_id, channel, destination) DO NOTHING",
                tuple(d[c] for c in _COLUMNS)) or 0
        return inserted

    def claim_due(self, channels, limit=20):
        """يطالب بالتسليمات المستحقة لقنوات معينة؛ يعيد قائمة dict."""
        db = self._db()
        now = time.time()
        # استرداد مطالبات منتهية (انهيار أثناء الإرسال).
        db.execute(
            "UPDATE notification_outbox SET status='pending', lease_until=NULL "
            "WHERE status='sending' AND lease_until IS NOT NULL AND lease_until < ?",
            (now,))
        marks = ",".join("?" * len(channels))
        rows = db.query(
            "SELECT " + ",".join(_COLUMNS) + " FROM notification_outbox "
            f"WHERE channel IN ({marks}) AND status='pending' "
            "AND next_attempt_at <= ? ORDER BY created_at LIMIT ?",
            tuple(channels) + (now, int(limit)))
        claimed = []
        for row in rows or []:
            d = dict(zip(_COLUMNS, row, strict=False))
            won = db.execute(
                "UPDATE notification_outbox SET status='sending', "
                "attempts=attempts+1, lease_until=?, updated_at=? "
                "WHERE id=? AND status='pending' AND next_attempt_at <= ?",
                (now + LEASE_SECONDS, now, d["id"], now))
            if won:
                d["attempts"] = int(d["attempts"] or 0) + 1
                d["status"] = "sending"
                claimed.append(d)
        return claimed

    def mark_sent(self, delivery_id):
        now = time.time()
        self._db().execute(
            "UPDATE notification_outbox SET status='sent', sent_at=?, "
            "lease_until=NULL, updated_at=?, last_error=NULL WHERE id=?",
            (now, now, delivery_id))

    def mark_dropped(self, delivery_id, reason):
        now = time.time()
        self._db().execute(
            "UPDATE notification_outbox SET status='dropped', lease_until=NULL, "
            "updated_at=?, last_error=? WHERE id=?",
            (now, str(reason)[:300], delivery_id))
        self._log(f"إشعار أُسقط ({reason}) — سُجّل dropped في outbox")

    def mark_failed(self, delivery, error, *, http_status=None,
                    retry_after=None, permanent=False):
        """يسجل فشل محاولة؛ يعيد 'dead' أو 'pending' (ستُعاد)."""
        db = self._db()
        now = time.time()
        attempts = int(delivery.get("attempts") or 1)
        age = now - float(delivery.get("created_at") or now)
        if permanent or attempts >= MAX_ATTEMPTS or age > MAX_AGE_SECONDS:
            db.execute(
                "UPDATE notification_outbox SET status='dead', lease_until=NULL, "
                "updated_at=?, last_status=?, last_error=? WHERE id=?",
                (now, http_status, str(error)[:300], delivery["id"]))
            self._log(f"إشعار {delivery.get('channel')} مات نهائياً بعد "
                      f"{attempts} محاولة: {error}")
            return "dead"
        base = _BASE_DELAY.get(delivery.get("channel"), 10)
        delay = min(_MAX_DELAY, base * (2 ** (attempts - 1)))
        delay *= random.uniform(0.5, 1.5)  # jitter يمنع تزامن الإعادات
        if retry_after:
            delay = max(delay, min(_MAX_RETRY_AFTER, float(retry_after)))
        db.execute(
            "UPDATE notification_outbox SET status='pending', lease_until=NULL, "
            "next_attempt_at=?, updated_at=?, last_status=?, last_error=? "
            "WHERE id=?",
            (now + delay, now, http_status, str(error)[:300], delivery["id"]))
        return "pending"

    def stats(self):
        rows = self._db().query(
            "SELECT channel, status, COUNT(*) FROM notification_outbox "
            "GROUP BY channel, status")
        out = {}
        for channel, status, count in rows or []:
            out.setdefault(channel, {})[status] = int(count or 0)
        return out

    def prune(self, keep_days):
        cutoff = time.time() - max(1, int(keep_days)) * 86400
        return self._db().execute(
            "DELETE FROM notification_outbox "
            "WHERE status IN ('sent','dead','dropped') AND updated_at < ?",
            (cutoff,))
