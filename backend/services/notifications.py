# -*- coding: utf-8 -*-
"""خدمة الإشعارات: تيليجرام، البريد، Webhook، Slack/Teams، وسياسة التصعيد.

هذه الخدمة لا تقرأ ``config.yaml`` ولا تنشئ اتصالات عند الاستيراد. تُحقن فيها:

- ``log`` و``now_str`` و``to_int`` و``notif_on``: دوال من طبقة التركيب.
- ``get_email`` و``get_webhook``...: getters لأن الإعدادات تُعاد ربطها وقت
  التشغيل عبر ``apply_runtime_config``.
- الطوابير والجلسات: كائنات مشتركة يملكها ``nabd.py`` حتى تبقى قابلة للفحص.

عند حقن ``outbox`` تصبح التسليمات دائمة في قاعدة البيانات وتنجو من
إعادة التشغيل، وتبقى الطوابير إشارة إيقاظ للعمال. بدونه (``outbox=None``)
يبقى السلوك القديم بطوابير الذاكرة كما هو.
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import os
import queue
import re
import smtplib
import socket
import ssl
import time
import uuid
from collections import deque
from email.utils import parsedate_to_datetime
from email.message import EmailMessage
from urllib.parse import urlsplit

from backend.i18n import normalize_language, translate
from backend.services.outbox import new_delivery


class NotificationService:
    """يرسل التنبيهات عبر القنوات مع سياسة التصعيد وإعادة المحاولة."""

    def __init__(
        self,
        *,
        log,
        now_str,
        to_int,
        notif_on,
        get_version,
        get_email,
        get_webhook,
        get_sms=None,
        get_policies,
        get_templates,
        get_escalation_state,
        escalation_lock,
        get_notification_actions=None,
        get_language=None,
        webpush_send=None,
        get_tg_on,
        get_token,
        get_chats,
        emailq,
        hookq,
        smsq=None,
        outq,
        email_max_queue,
        hook_max_queue,
        sms_max_queue=100,
        tg_max_queue,
        tg_max_pending,
        tg_session,
        hook_session,
        outbox=None,
    ):
        self._log = log
        self._now_str = now_str
        self._to_int = to_int
        self._notif_on = notif_on
        self._get_version = get_version
        self._get_email = get_email
        self._get_webhook = get_webhook
        self._get_sms = get_sms or (lambda: {})
        self._get_policies = get_policies
        self._get_templates = get_templates
        self._get_escalation_state = get_escalation_state
        self._escalation_lock = escalation_lock
        self._get_notification_actions = get_notification_actions or (lambda: [])
        self._get_language = get_language
        self._webpush_send = webpush_send or (lambda: "ar")
        self._action_state = {}
        self._get_tg_on = get_tg_on
        self._get_token = get_token
        self._get_chats = get_chats
        self.emailq = emailq
        self.hookq = hookq
        self.smsq = smsq
        self.outq = outq
        self.email_max_queue = email_max_queue
        self.hook_max_queue = hook_max_queue
        self.sms_max_queue = sms_max_queue
        self.tg_max_queue = tg_max_queue
        self.tg_max_pending = tg_max_pending
        self.tg_session = tg_session
        self.hook_session = hook_session
        self._outbox = outbox
        self._outbox_buffer = []  # تسليمات تعذّر إدخالها (DB متوقفة) حتى تعود
        self._counters = {}

    def _language(self):
        try:
            return normalize_language(self._get_language())
        except Exception:
            return "ar"

    def _t(self, text):
        """Translate outgoing text when the server language is English."""
        return translate(text, self._language())

    # ------------------------------------------------------------ الأهلية
    def email_ready(self):
        em = self._get_email() or {}
        return bool(em.get("enabled") and em.get("host") and em.get("to"))

    def webhook_ready(self):
        wh = self._get_webhook() or {}
        url = str(wh.get("url") or "").strip()
        return bool(wh.get("enabled") and url.startswith(("http://", "https://")))

    def webhook_on(self, kind):
        if not self.webhook_ready():
            return False
        kinds = (self._get_webhook() or {}).get("kinds") or []
        return not kinds or not kind or kind in kinds

    def sms_ready(self):
        sms = self._get_sms() or {}
        url = str(sms.get("url") or "").strip()
        to = list(sms.get("to") or [])
        return bool(sms.get("enabled") and url.startswith(("http://", "https://")) and to)

    def chat_kinds_on(self, kind):
        """هل يُرسل هذا النوع إلى Slack/Teams؟ يتبع نفس قائمة الأنواع."""
        kinds = (self._get_webhook() or {}).get("kinds") or []
        return not kinds or not kind or kind in kinds

    # ------------------------------------------------------------ Outbox
    def _count(self, channel, name):
        self._counters.setdefault(channel, {})[name] = \
            self._counters.setdefault(channel, {}).get(name, 0) + 1

    def outbox_stats(self):
        stats = {ch: dict(c) for ch, c in self._counters.items()}
        if self._outbox is not None:
            try:
                for channel, by_status in self._outbox.stats().items():
                    stats.setdefault(channel, {}).update(by_status)
            except Exception:
                pass
        if self._outbox_buffer:
            stats["buffered_no_db"] = len(self._outbox_buffer)
        return stats

    def _enqueue_outbox(self, deliveries):
        if self._outbox is None or not deliveries:
            return
        try:
            self._outbox.enqueue(deliveries)
            for d in deliveries:
                self._count(d["channel"], "enqueued")
        except Exception as e:
            # قاعدة البيانات متوقفة/الجدول غير جاهز: احتفظ بالتسليمات في
            # الذاكرة وحاول لاحقاً بدل إسقاطها أو كسر حلقة المراقبة.
            self._outbox_buffer.extend(deliveries)
            del self._outbox_buffer[:-1000]
            for d in deliveries:
                self._count(d["channel"], "fallback_no_db")
            self._log(f"تعذر إدخال إشعارات في outbox (ستُحفظ مؤقتاً): {e}")

    def _flush_outbox_buffer(self):
        if self._outbox is None or not self._outbox_buffer:
            return
        buffered, self._outbox_buffer = self._outbox_buffer, []
        try:
            self._outbox.enqueue(buffered)
        except Exception:
            self._outbox_buffer = buffered + self._outbox_buffer

    @staticmethod
    def _retry_after_seconds(response):
        """Retry-After من الترويسة (ثوانٍ أو تاريخ) أو جسم تيليجرام."""
        try:
            raw = (response.headers or {}).get("Retry-After")
            if raw:
                raw = str(raw).strip()
                if raw.isdigit():
                    return int(raw)
                when = parsedate_to_datetime(raw)
                if when is not None:
                    return max(0, int(when.timestamp() - time.time()))
        except Exception:
            pass
        try:
            params = (response.json() or {}).get("parameters") or {}
            if params.get("retry_after"):
                return int(params["retry_after"])
        except Exception:
            pass
        return None

    def _deliver_outbox(self, delivery):
        """يرسل تسليمة واحدة ويسجل نتيجتها في الـOutbox."""
        channel = delivery["channel"]
        text, kind = delivery["text"], delivery.get("kind") or "info"
        if channel == "telegram":
            if not self._get_token():
                self._outbox.mark_dropped(delivery["id"], "config_missing: telegram token")
                self._count(channel, "dropped_config")
                return
            outcome, status, retry_after, error = self._tg_send_result(
                delivery["destination"], text)
        elif channel == "email":
            if not self.email_ready():
                self._outbox.mark_dropped(delivery["id"], "config_missing: email")
                self._count(channel, "dropped_config")
                return
            first = next((ln for ln in str(text).splitlines() if ln.strip()), "تنبيه نبض")
            outcome, status, retry_after, error = self._email_send_result(
                "نبض — " + first[:120], text, message_id=delivery["id"])
        elif channel == "webhook":
            if not self.webhook_ready():
                self._outbox.mark_dropped(delivery["id"], "config_missing: webhook")
                self._count(channel, "dropped_config")
                return
            outcome, status, retry_after, error = self._webhook_send_result(
                text, kind, event_id=delivery["event_id"],
                delivery_id=delivery["id"])
        elif channel in ("slack", "teams", "whatsapp"):
            if not (self._get_webhook() or {}).get(channel + "_url"):
                self._outbox.mark_dropped(delivery["id"], f"config_missing: {channel}")
                self._count(channel, "dropped_config")
                return
            outcome, status, retry_after, error = self._chat_send_result(text, channel)
        elif channel == "sms":
            if not self.sms_ready():
                self._outbox.mark_dropped(delivery["id"], "config_missing: sms")
                self._count(channel, "dropped_config")
                return
            outcome, status, retry_after, error = self._sms_send_result(
                text, kind, event_id=delivery["event_id"],
                delivery_id=delivery["id"])
        else:
            self._outbox.mark_dropped(delivery["id"], f"unknown channel: {channel}")
            return
        if outcome == "ok":
            self._outbox.mark_sent(delivery["id"])
            self._count(channel, "sent")
        elif outcome == "drop":
            self._outbox.mark_failed(delivery, error, http_status=status,
                                     permanent=True)
            self._count(channel, "dead")
        else:
            state = self._outbox.mark_failed(
                delivery, error, http_status=status, retry_after=retry_after)
            self._count(channel, "dead" if state == "dead" else "retried")

    def _outbox_worker(self, channels, wakeup_queue):
        """عامل دائم: يصرّف المستحق من DB؛ حمولة الطابور إشارة إيقاظ فقط."""
        while True:
            try:
                while True:
                    wakeup_queue.get_nowait()
            except Exception:
                pass
            try:
                self._flush_outbox_buffer()
                due = self._outbox.claim_due(channels)
            except Exception as e:
                self._log(f"تعذر قراءة outbox الإشعارات: {e}")
                time.sleep(5)
                continue
            if not due:
                time.sleep(1)
                continue
            for delivery in due:
                try:
                    self._deliver_outbox(delivery)
                except Exception as e:
                    try:
                        self._outbox.mark_failed(delivery, str(e))
                    except Exception:
                        pass

    # ------------------------------------------------------------ القوالب
    def fill_template(self, tpl, values):
        """يستبدل {key} بالقيم المعروفة فقط، ويترك غير المعروف كما هو."""
        def sub(m):
            return str(values.get(m.group(1), m.group(0)))
        return re.sub(r"\{(\w+)\}", sub, tpl)

    def escalated_notify(self, text, kind):
        """يطبّق سياسة التصعيد بعد تكرار تنبيهات غير مستلمة.

        يعيد (نص, نوع) الواجب إرسالهما، ولا يرفع استثناءاً أبداً: عند أي خطأ
        يعيد التنبيه الأصلي كما هو حتى لا تتعطل دورة المراقبة.
        """
        try:
            policies = self._get_policies()
            policy = policies.get(kind) or policies["default"]
            interval = max(1, int(policy["interval_minutes"])) * 60
            now = time.time()
            state = self._get_escalation_state()
            with self._escalation_lock:
                st = state.get(kind)
                if not st or now - st["first"] > interval * (policy["retries"] + 2):
                    state[kind] = {"first": now, "last": now,
                                   "count": 1, "fallback": False}
                    return text, kind
                st["count"] += 1
                if now - st["last"] < interval:
                    return text, kind
                st["last"] = now
                if not st["fallback"] and st["count"] > policy["retries"]:
                    st["fallback"] = True
                    fb = policy["fallback_kind"]
                    templates = self._get_templates()
                    short = (templates.get(kind) or templates["default"])[0]
                    head = self.fill_template(short, {
                        "first": text.splitlines()[0] if text else "",
                        "kind": kind, "time": self._now_str()})
                    return ("⬆️ تصعيد: التنبيه التالي لم يُستلم\n" + head
                            + "\n\n" + text, fb)
            return text, kind
        except Exception:
            return text, kind

    # ------------------------------------------------------------ التوزيع
    def _resolve_action_media(self, kind):
        try:
            actions = self._get_notification_actions() or []
        except Exception:
            actions = []
        if not actions:
            return None
        kind = str(kind or '')
        now = time.time()
        for a in actions:
            if not isinstance(a, dict) or not a.get('enabled', True):
                continue
            kinds = a.get('kinds') or []
            if kinds and kind not in kinds:
                continue
            steps = [s for s in (a.get('steps') or []) if isinstance(s, dict)]
            if not steps:
                steps = [{"delay_minutes": 0, "media": ["telegram"], "message_prefix": ""}]
            steps = sorted(steps, key=lambda x: int(x.get('delay_minutes', 0) or 0))
            key = str(a.get('name') or 'action') + '|' + kind
            st = self._action_state.get(key)
            if not st or now - float(st.get('first', 0)) > 24*3600:
                st = {'first': now}
                self._action_state[key] = st
            elapsed_min = (now - float(st.get('first', now))) / 60.0
            chosen = steps[0]
            for step in steps:
                if elapsed_min + 0.001 >= int(step.get('delay_minutes', 0) or 0):
                    chosen = step
            media = [str(m).strip().lower() for m in (chosen.get('media') or []) if str(m).strip()]
            if not media:
                media = ['telegram']
            prefix = str(chosen.get('message_prefix') or '').strip()
            return set(media), prefix
        return None

    def notify(self, text, kind=None, escalate=True, event_id=None):
        """Send notification via channels; supports Actions/Steps/Media when configured.

        ``event_id`` اختياري: تمريره يجعل إعادة نفس الإشعار آمنة (لا
        تسليمات مكررة في الـOutbox بفضل قيد التفرد).
        """
        text = str(text)
        self._log("إشعار: " + text.replace("\n", " | "))
        if kind and not self._notif_on(kind):
            return
        final_text, send_kind = text, kind
        if escalate and kind:
            final_text, send_kind = self.escalated_notify(text, kind)

        action = self._resolve_action_media(send_kind or kind)
        media = None
        if action:
            media, prefix = action
            if prefix:
                final_text = prefix + "\n" + final_text
        final_text = self._t(final_text)

        def _media_allowed(name):
            return media is None or name in media

        deliveries = []
        event_id = str(event_id or uuid.uuid4().hex)

        def _deliver(channel, destination=""):
            if self._outbox is not None:
                deliveries.append(new_delivery(
                    event_id, channel, final_text, send_kind, destination))

        if _media_allowed("email") and self.email_ready():
            try:
                while self.emailq.qsize() >= self.email_max_queue:
                    self.emailq.get_nowait()
            except Exception:
                pass
            self.emailq.put(final_text)
            _deliver("email")
        if _media_allowed("webhook") and self.webhook_on(send_kind):
            try:
                while self.hookq.qsize() >= self.hook_max_queue:
                    self.hookq.get_nowait()
            except Exception:
                pass
            self.hookq.put((final_text, send_kind or "info", "webhook"))
            _deliver("webhook")
        if self.chat_kinds_on(send_kind):
            for channel in ("slack", "teams", "whatsapp"):
                if not _media_allowed(channel):
                    continue
                if not (self._get_webhook() or {}).get(channel + "_url"):
                    continue
                try:
                    while self.hookq.qsize() >= self.hook_max_queue:
                        self.hookq.get_nowait()
                except Exception:
                    pass
                self.hookq.put((final_text, send_kind or "info", channel))
                _deliver(channel)
        if _media_allowed("sms") and self.sms_ready() and self.smsq is not None:
            try:
                while self.smsq.qsize() >= self.sms_max_queue:
                    self.smsq.get_nowait()
            except Exception:
                pass
            self.smsq.put((final_text, send_kind or "info"))
            _deliver("sms")
        if _media_allowed("telegram") and self._get_tg_on():
            try:
                while self.outq.qsize() >= self.tg_max_queue:
                    self.outq.get_nowait()
            except Exception:
                pass
            self.outq.put(final_text)
            for chat in self._get_chats():
                _deliver("telegram", str(chat))
        if _media_allowed("push") and self._webpush_send is not None:
            try:
                self._webpush_send(final_text)
            except Exception:
                pass
        self._enqueue_outbox(deliveries)

    # ------------------------------------------------------------ تيليجرام
    def _tg_send_result(self, chat, text):
        """(outcome, http_status, retry_after, error) — outcome: ok/drop/retry."""
        text = self._t(str(text))
        try:
            r = self.tg_session.post(
                f"https://api.telegram.org/bot{self._get_token()}/sendMessage",
                data={
                    "chat_id": chat,
                    "text": text[:3900],
                    "disable_web_page_preview": "true",
                },
                timeout=15,
            )
        except Exception as e:
            return "retry", None, None, str(e) or "network error"
        if r.ok:
            return "ok", r.status_code, None, None
        error = f"telegram {r.status_code}: {r.text[:120]}"
        if r.status_code in (400, 401, 403, 404):
            # 401 توكن باطل: خطأ دائم، لا إعادة لا نهائية تجمّد الطابور.
            self._log(f"تيليجرام رفض المحادثة {chat}: {r.status_code} {r.text[:120]}")
            return "drop", r.status_code, None, error
        self._log(f"تيليجرام: {r.status_code} {r.text[:120]}")
        return "retry", r.status_code, self._retry_after_seconds(r), error

    def tg_send(self, chat, text):
        """ترجع "ok" عند النجاح، "drop" عند خطأ دائم، و"retry" عند خطأ مؤقت."""
        return self._tg_send_result(chat, text)[0]

    def tg_worker(self):
        if self._outbox is not None:
            return self._outbox_worker(("telegram",), self.outq)
        pending = deque()  # عناصرها [نص, مجموعة المحادثات المتبقية]
        backoff = 5
        while True:
            try:
                while True:
                    pending.append([self.outq.get_nowait(), set(self._get_chats())])
            except queue.Empty:
                pass
            while len(pending) > self.tg_max_pending:
                pending.popleft()
            if not pending:
                time.sleep(1)
                continue
            item = pending[0]
            for chat in list(item[1]):
                if self.tg_send(chat, item[0]) != "retry":
                    item[1].discard(chat)
            if not item[1]:
                pending.popleft()
                backoff = 5
            else:
                time.sleep(backoff)
                backoff = min(300, backoff * 2)

    # ------------------------------------------------------------ البريد
    def _email_send_result(self, subject, text, message_id=None):
        """(outcome, http_status, retry_after, error) — outcome: ok/drop/retry."""
        err = self.email_send(subject, text, message_id=message_id)
        if err is None:
            return "ok", None, None, None
        # أخطاء ضبط/مصادقة دائمة، وبقية أخطاء SMTP/الشبكة مؤقتة غالباً.
        permanent = any(marker in err for marker in (
            "لم يُضبط", "لم يُحدد", "Authentication", "authentication",
            "535", "550", "553"))
        return ("drop" if permanent else "retry"), None, None, err

    def email_send(self, subject, text, message_id=None):
        """يرسل رسالة بريد واحدة. يعيد None عند النجاح أو نص الخطأ."""
        subject, text = self._t(str(subject)), self._t(str(text))
        em = dict(self._get_email() or {})
        host = str(em.get("host") or "").strip()
        to = list(em.get("to") or [])
        if not host or not to:
            return "لم يُضبط خادم البريد أو المستلمون"
        sender = str(em.get("from") or em.get("user") or "").strip()
        if not sender:
            return "لم يُحدد مرسل البريد (from)"
        password = os.environ.get("NABD_SMTP_PASSWORD", "") or str(em.get("password") or "")
        msg = EmailMessage()
        msg["Subject"] = str(subject)[:180]
        msg["From"] = sender
        msg["To"] = ", ".join(to)
        if message_id:
            msg["Message-ID"] = f"<{message_id}@nabd>"
        msg.set_content(str(text))
        port = self._to_int(em.get("port"), 587) or 587
        context = ssl.create_default_context()
        try:
            if em.get("ssl"):
                server = smtplib.SMTP_SSL(host, port, timeout=25, context=context)
            else:
                server = smtplib.SMTP(host, port, timeout=25)
            with server:
                server.ehlo()
                if em.get("tls") and not em.get("ssl"):
                    server.starttls(context=context)
                    server.ehlo()
                if em.get("user"):
                    server.login(em["user"], password)
                server.send_message(msg)
            return None
        except Exception as e:
            return str(e)

    def email_worker(self):
        if self._outbox is not None:
            return self._outbox_worker(("email",), self.emailq)
        pending = deque()  # [نص, محاولات]
        while True:
            try:
                while True:
                    pending.append([self.emailq.get_nowait(), 0])
            except queue.Empty:
                pass
            while len(pending) > self.email_max_queue:
                pending.popleft()
            if not pending:
                time.sleep(1)
                continue
            text, tries = pending[0]
            first = next((ln for ln in str(text).splitlines() if ln.strip()), "تنبيه نبض")
            err = self.email_send("نبض — " + first[:120], text)
            if err is None:
                pending.popleft()
                continue
            tries += 1
            pending[0][1] = tries
            if tries >= 3:
                self._log(f"تعذر إرسال البريد بعد 3 محاولات: {err}")
                pending.popleft()
            else:
                time.sleep(min(120, 15 * tries))

    def _unsafe_webhook_url(self, url):
        try:
            p = urlsplit(url)
        except Exception:
            return "رابط Webhook غير صالح"
        host = (p.hostname or "").strip().lower()
        if not host:
            return "رابط Webhook غير صالح"
        if host == "localhost" or host.endswith(".local"):
            return "رابط Webhook غير مسموح (وجهة داخلية/محلية)"
        try:
            port = p.port or (443 if p.scheme == "https" else 80)
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except Exception:
            return "تعذر التحقق من وجهة Webhook"
        for info in infos:
            ip = ipaddress.ip_address(info[4][0])
            if (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved
                    or ip.is_multicast or ip.is_unspecified):
                return "رابط Webhook غير مسموح (وجهة داخلية/محلية)"
        return None

    # ------------------------------------------------------------ Webhook
    def webhook_send(self, text, kind="info", url=None, secret=None,
                     event_id=None, delivery_id=None):
        """يرسل حدثاً JSON إلى Webhook. يعيد ok/drop/retry أو نص الخطأ للاختبار."""
        return self._webhook_send_result(
            text, kind, url=url, secret=secret,
            event_id=event_id, delivery_id=delivery_id)[3]

    def _webhook_send_result(self, text, kind="info", url=None, secret=None,
                             event_id=None, delivery_id=None):
        text = self._t(str(text))
        wh = self._get_webhook() or {}
        url = str(url if url is not None else wh.get("url") or "").strip()
        if not url.startswith(("http://", "https://")) or len(url) > 2000:
            msg = "رابط Webhook غير صالح (يجب أن يبدأ بـ http:// أو https://)"
            return "drop", None, None, msg
        unsafe = self._unsafe_webhook_url(url)
        if unsafe:
            return "drop", None, None, unsafe
        secret = str(secret if secret is not None else wh.get("secret") or "")
        version = self._get_version()
        payload = {
            "source": "nabd",
            "version": version,
            "kind": str(kind or "info")[:64],
            "title": str(text).splitlines()[0][:180] if str(text).splitlines() else "نبض",
            "text": str(text)[:8000],
            "timestamp": time.time(),
            "time": self._now_str(),
            "event_id": str(event_id or ""),
        }
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        headers = {
            "Content-Type": "application/json; charset=utf-8",
            "User-Agent": "Nabd/" + str(version),
            "X-Nabd-Source": "nabd",
            "X-Nabd-Event": payload["kind"],
        }
        if delivery_id:
            headers["Idempotency-Key"] = str(delivery_id)
        if event_id:
            headers["X-Nabd-Event-Id"] = str(event_id)
        if secret:
            headers["X-Nabd-Signature"] = "sha256=" + hmac.new(
                secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
        try:
            r = self.hook_session.post(url, data=body, headers=headers, timeout=12, allow_redirects=False)
        except Exception as e:
            return "retry", None, None, str(e) or "network error"
        if 300 <= r.status_code < 400:
            return "drop", r.status_code, None, "drop (redirect blocked)"
        if 200 <= r.status_code < 300:
            return "ok", r.status_code, None, "ok"
        if r.status_code in (408, 429) or r.status_code >= 500:
            return ("retry", r.status_code, self._retry_after_seconds(r),
                    f"retry ({r.status_code})")
        return "drop", r.status_code, None, f"drop ({r.status_code})"

    def chat_send(self, text, channel="slack", url=None):
        """يرسل نصاً إلى Slack أو Teams Incoming Webhook. يعيد ok/drop/retry."""
        return self._chat_send_result(text, channel, url=url)[3]

    def _chat_send_result(self, text, channel="slack", url=None):
        text = self._t(str(text))
        wh = self._get_webhook() or {}
        if channel == "slack":
            url = str(url if url is not None else wh.get("slack_url") or "").strip()
            payload = {"text": str(text)[:3900]}
        elif channel == "whatsapp":
            url = str(url if url is not None else wh.get("whatsapp_url") or "").strip()
            payload = {"text": str(text)[:3900]}
        else:
            url = str(url if url is not None else wh.get("teams_url") or "").strip()
            first = (str(text).splitlines() or ["نبض"])[0][:120]
            payload = {"@type": "MessageCard",
                       "@context": "https://schema.org/extensions",
                       "summary": first, "themeColor": "D62222",
                       "text": str(text)[:3900].replace("\n", "\n\n")}
        if not url.startswith(("http://", "https://")) or len(url) > 2000:
            return "drop", None, None, "drop (رابط غير مضبوط)"
        unsafe = self._unsafe_webhook_url(url)
        if unsafe:
            return "drop", None, None, f"drop ({unsafe})"
        try:
            if channel == "whatsapp" and "{text}" in url:
                from urllib.parse import quote
                r = self.hook_session.get(
                    url.replace("{text}", quote(str(text)[:1500])),
                    timeout=12, allow_redirects=False)
            else:
                r = self.hook_session.post(url, json=payload, timeout=12, allow_redirects=False)
        except Exception as e:
            return "retry", None, None, str(e) or "network error"
        if 300 <= r.status_code < 400:
            return "drop", r.status_code, None, "drop (redirect blocked)"
        if 200 <= r.status_code < 300:
            return "ok", r.status_code, None, "ok"
        if r.status_code in (408, 429) or r.status_code >= 500:
            return ("retry", r.status_code, self._retry_after_seconds(r),
                    f"retry ({r.status_code})")
        return "drop", r.status_code, None, f"drop ({r.status_code})"

    def webhook_worker(self):
        if self._outbox is not None:
            return self._outbox_worker(("webhook", "slack", "teams", "whatsapp"), self.hookq)
        pending = deque()  # [نص, نوع, قناة, محاولات]
        while True:
            try:
                while True:
                    item = self.hookq.get_nowait()
                    text, kind, channel = (item if len(item) == 3
                                           else (item[0], item[1], "webhook"))
                    pending.append([text, kind, channel, 0])
            except queue.Empty:
                pass
            while len(pending) > self.hook_max_queue:
                pending.popleft()
            if not pending:
                time.sleep(1)
                continue
            text, kind, channel, tries = pending[0]
            result = (self.webhook_send(text, kind) if channel == "webhook"
                      else self.chat_send(text, channel))
            if result == "ok" or result.startswith("drop"):
                pending.popleft()
                if result.startswith("drop"):
                    self._log(f"{channel} رفض الإرسال: {result}")
                continue
            tries += 1
            pending[0][3] = tries
            if tries >= 3:
                self._log(f"تعذر إرسال {channel} بعد 3 محاولات: {result}")
                pending.popleft()
            else:
                time.sleep(min(60, 10 * tries))

    # ------------------------------------------------------------ SMS
    def sms_send(self, text, kind="info", event_id=None, delivery_id=None):
        return self._sms_send_result(
            text, kind, event_id=event_id, delivery_id=delivery_id)[3]

    def _sms_send_result(self, text, kind="info", event_id=None, delivery_id=None):
        text = self._t(str(text))
        sms = self._get_sms() or {}
        url = str(sms.get("url") or "").strip()
        to = [str(x).strip() for x in (sms.get("to") or []) if str(x).strip()]
        if not url.startswith(("http://", "https://")) or len(url) > 2000:
            return "drop", None, None, "drop (bad sms url)"
        if not to:
            return "drop", None, None, "drop (no sms recipients)"
        unsafe = self._unsafe_webhook_url(url)
        if unsafe:
            return "drop", None, None, f"drop ({unsafe})"
        payload = {
            "source": "nabd",
            "kind": str(kind or "info")[:64],
            "to": to[:20],
            "from": str(sms.get("from") or "")[:80],
            "message": str(text)[:1000],
            "timestamp": time.time(),
            "time": self._now_str(),
            "event_id": str(event_id or ""),
        }
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        headers = {
            "Content-Type": "application/json; charset=utf-8",
            "User-Agent": "Nabd/" + str(self._get_version()),
            "X-Nabd-Source": "nabd",
            "X-Nabd-Event": payload["kind"],
        }
        if delivery_id:
            headers["Idempotency-Key"] = str(delivery_id)
        if event_id:
            headers["X-Nabd-Event-Id"] = str(event_id)
        token = str(sms.get("token") or "")
        if token:
            headers["Authorization"] = "Bearer " + token
        timeout = self._to_int(sms.get("timeout"), 10) or 10
        try:
            r = self.hook_session.post(url, data=body, headers=headers, timeout=timeout, allow_redirects=False)
        except Exception as e:
            return "retry", None, None, str(e) or "network error"
        if 300 <= r.status_code < 400:
            return "drop", r.status_code, None, "drop (redirect blocked)"
        if 200 <= r.status_code < 300:
            return "ok", r.status_code, None, "ok"
        if r.status_code in (408, 429) or r.status_code >= 500:
            return ("retry", r.status_code, self._retry_after_seconds(r),
                    f"retry ({r.status_code})")
        return "drop", r.status_code, None, f"drop ({r.status_code})"

    def sms_worker(self):
        if self.smsq is None:
            return
        if self._outbox is not None:
            return self._outbox_worker(("sms",), self.smsq)
        pending = deque()  # [text, kind, tries]
        while True:
            try:
                while True:
                    item = self.smsq.get_nowait()
                    text, kind = (item if len(item) == 2 else (item[0], "info"))
                    pending.append([text, kind, 0])
            except queue.Empty:
                pass
            while len(pending) > self.sms_max_queue:
                pending.popleft()
            if not pending:
                time.sleep(1)
                continue
            text, kind, tries = pending[0]
            result = self.sms_send(text, kind)
            if result == "ok" or str(result).startswith("drop"):
                pending.popleft()
                if str(result).startswith("drop"):
                    self._log(f"SMS drop: {result}")
                continue
            tries += 1
            pending[0][2] = tries
            if tries >= 3:
                self._log(f"SMS failed after retries: {result}")
                pending.popleft()
            else:
                time.sleep(min(60, 10 * tries))
