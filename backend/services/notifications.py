# -*- coding: utf-8 -*-
"""خدمة الإشعارات: تيليجرام، البريد، Webhook، Slack/Teams، وسياسة التصعيد.

هذه الخدمة لا تقرأ ``config.yaml`` ولا تنشئ اتصالات عند الاستيراد. تُحقن فيها:

- ``log`` و``now_str`` و``to_int`` و``notif_on``: دوال من طبقة التركيب.
- ``get_email`` و``get_webhook``...: getters لأن الإعدادات تُعاد ربطها وقت
  التشغيل عبر ``apply_runtime_config``.
- الطوابير والجلسات: كائنات مشتركة يملكها ``nabd.py`` حتى تبقى قابلة للفحص.

السلوك مطابق تماماً للنسخة السابقة داخل ``nabd.py``؛ النقل تنظيمي فقط.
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
from collections import deque
from email.message import EmailMessage
from urllib.parse import urlsplit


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

    def notify(self, text, kind=None, escalate=True):
        """Send notification via channels; supports Actions/Steps/Media when configured."""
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

        def _media_allowed(name):
            return media is None or name in media

        if _media_allowed("email") and self.email_ready():
            try:
                while self.emailq.qsize() >= self.email_max_queue:
                    self.emailq.get_nowait()
            except Exception:
                pass
            self.emailq.put(final_text)
        if _media_allowed("webhook") and self.webhook_on(send_kind):
            try:
                while self.hookq.qsize() >= self.hook_max_queue:
                    self.hookq.get_nowait()
            except Exception:
                pass
            self.hookq.put((final_text, send_kind or "info", "webhook"))
        if self.chat_kinds_on(send_kind):
            for channel in ("slack", "teams"):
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
        if _media_allowed("sms") and self.sms_ready() and self.smsq is not None:
            try:
                while self.smsq.qsize() >= self.sms_max_queue:
                    self.smsq.get_nowait()
            except Exception:
                pass
            self.smsq.put((final_text, send_kind or "info"))
        if (not _media_allowed("telegram")) or (not self._get_tg_on()):
            return
        try:
            while self.outq.qsize() >= self.tg_max_queue:
                self.outq.get_nowait()
        except Exception:
            pass
        self.outq.put(final_text)

    # ------------------------------------------------------------ تيليجرام
    def tg_send(self, chat, text):
        """ترجع "ok" عند النجاح، "drop" عند خطأ دائم، و"retry" عند خطأ مؤقت."""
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
        except Exception:
            return "retry"  # غالباً الإنترنت مقطوع: تبقى الرسالة بالانتظار
        if r.ok:
            return "ok"
        if r.status_code in (400, 403):
            self._log(f"تيليجرام رفض المحادثة {chat}: {r.status_code} {r.text[:120]}")
            return "drop"  # خطأ دائم: لا فائدة من إعادة المحاولة
        self._log(f"تيليجرام: {r.status_code} {r.text[:120]}")
        return "retry"

    def tg_worker(self):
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
    def email_send(self, subject, text):
        """يرسل رسالة بريد واحدة. يعيد None عند النجاح أو نص الخطأ."""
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
    def webhook_send(self, text, kind="info", url=None, secret=None):
        """يرسل حدثاً JSON إلى Webhook. يعيد ok/drop/retry أو نص الخطأ للاختبار."""
        wh = self._get_webhook() or {}
        url = str(url if url is not None else wh.get("url") or "").strip()
        if not url.startswith(("http://", "https://")) or len(url) > 2000:
            return "رابط Webhook غير صالح (يجب أن يبدأ بـ http:// أو https://)"
        unsafe = self._unsafe_webhook_url(url)
        if unsafe:
            return unsafe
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
        }
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        headers = {
            "Content-Type": "application/json; charset=utf-8",
            "User-Agent": "Nabd/" + str(version),
            "X-Nabd-Source": "nabd",
            "X-Nabd-Event": payload["kind"],
        }
        if secret:
            headers["X-Nabd-Signature"] = "sha256=" + hmac.new(
                secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
        try:
            r = self.hook_session.post(url, data=body, headers=headers, timeout=12, allow_redirects=False)
        except Exception:
            return "retry"  # انقطاع شبكة مؤقت: تبقى الرسالة في الانتظار
        if 300 <= r.status_code < 400:
            return "drop (redirect blocked)"
        if 200 <= r.status_code < 300:
            return "ok"
        if r.status_code in (408, 429) or r.status_code >= 500:
            return f"retry ({r.status_code})"
        return f"drop ({r.status_code})"

    def chat_send(self, text, channel="slack", url=None):
        """يرسل نصاً إلى Slack أو Teams Incoming Webhook. يعيد ok/drop/retry."""
        wh = self._get_webhook() or {}
        if channel == "slack":
            url = str(url if url is not None else wh.get("slack_url") or "").strip()
            payload = {"text": str(text)[:3900]}
        else:
            url = str(url if url is not None else wh.get("teams_url") or "").strip()
            first = (str(text).splitlines() or ["نبض"])[0][:120]
            payload = {"@type": "MessageCard",
                       "@context": "https://schema.org/extensions",
                       "summary": first, "themeColor": "D62222",
                       "text": str(text)[:3900].replace("\n", "\n\n")}
        if not url.startswith(("http://", "https://")) or len(url) > 2000:
            return "drop (رابط غير مضبوط)"
        unsafe = self._unsafe_webhook_url(url)
        if unsafe:
            return f"drop ({unsafe})"
        try:
            r = self.hook_session.post(url, json=payload, timeout=12, allow_redirects=False)
        except Exception:
            return "retry"
        if 300 <= r.status_code < 400:
            return "drop (redirect blocked)"
        if 200 <= r.status_code < 300:
            return "ok"
        if r.status_code in (408, 429) or r.status_code >= 500:
            return f"retry ({r.status_code})"
        return f"drop ({r.status_code})"

    def webhook_worker(self):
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
    def sms_send(self, text, kind="info"):
        sms = self._get_sms() or {}
        url = str(sms.get("url") or "").strip()
        to = [str(x).strip() for x in (sms.get("to") or []) if str(x).strip()]
        if not url.startswith(("http://", "https://")) or len(url) > 2000:
            return "drop (bad sms url)"
        if not to:
            return "drop (no sms recipients)"
        unsafe = self._unsafe_webhook_url(url)
        if unsafe:
            return f"drop ({unsafe})"
        payload = {
            "source": "nabd",
            "kind": str(kind or "info")[:64],
            "to": to[:20],
            "from": str(sms.get("from") or "")[:80],
            "message": str(text)[:1000],
            "timestamp": time.time(),
            "time": self._now_str(),
        }
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        headers = {
            "Content-Type": "application/json; charset=utf-8",
            "User-Agent": "Nabd/" + str(self._get_version()),
            "X-Nabd-Source": "nabd",
            "X-Nabd-Event": payload["kind"],
        }
        token = str(sms.get("token") or "")
        if token:
            headers["Authorization"] = "Bearer " + token
        timeout = self._to_int(sms.get("timeout"), 10) or 10
        try:
            r = self.hook_session.post(url, data=body, headers=headers, timeout=timeout, allow_redirects=False)
        except Exception:
            return "retry"
        if 300 <= r.status_code < 400:
            return "drop (redirect blocked)"
        if 200 <= r.status_code < 300:
            return "ok"
        if r.status_code in (408, 429) or r.status_code >= 500:
            return f"retry ({r.status_code})"
        return f"drop ({r.status_code})"

    def sms_worker(self):
        if self.smsq is None:
            return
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
