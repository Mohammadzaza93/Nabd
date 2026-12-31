# -*- coding: utf-8 -*-
"""أوامر بوت تيليجرام: استقبال الأوامر وتنفيذها والرد.

انتقلت من nabd.py (تقسيم الملفات الكبيرة). حالة التطبيق تُقرأ عبر
configure(get=...) من فضاء أسماء nabd عند كل استدعاء.
"""
import os
import threading
import time

import requests

from backend.i18n import language_from_config, translate as _translate

_GET = None


def configure(*, get):
    global _GET
    _GET = get


def _g(name):
    return _GET(name)


TG_CMD_OFFSET = 0
TG_CMD_LOCK = threading.Lock()


def _tg_api(method, payload=None, timeout=20):
    token = str((_g('CFG').get('telegram') or {}).get('token') or '').strip()
    if not token:
        return None
    try:
        r = requests.post(f"https://api.telegram.org/bot{token}/{method}", data=payload or {}, timeout=timeout)
        return r.json()
    except Exception:
        return None


def _tg_send_chat(chat_id, text):
    return _tg_api('sendMessage', {
        'chat_id': str(chat_id),
        'text': _translate(str(text), language_from_config(_g('CFG')))[:3900],
        'disable_web_page_preview': 'true'
    }, timeout=15)


def _parse_duration_seconds(token, default=3600):
    t = str(token or '').strip().lower()
    if not t:
        return default
    try:
        if t.endswith('h'):
            return max(60, int(float(t[:-1]) * 3600))
        if t.endswith('m'):
            return max(60, int(float(t[:-1]) * 60))
        if t.endswith('d'):
            return max(60, int(float(t[:-1]) * 86400))
        return max(60, int(float(t)) * 60)
    except Exception:
        return default


def _find_device_by_name_or_ip(q):
    q = str(q or '').strip().lower()
    if not q:
        return None
    with _g('LOCK'):
        for d in _g('DEVS').values():
            if str(d.get('name') or '').strip().lower() == q or str(d.get('ip') or '').strip().lower() == q:
                return dict(d)
        for d in _g('DEVS').values():
            if q in str(d.get('name') or '').strip().lower():
                return dict(d)
    return None


def _handle_tg_command(chat_id, text):
    parts = str(text or '').strip().split()
    if not parts:
        return
    cmd = parts[0].split('@')[0].lower()
    args = parts[1:]
    if cmd in ('/start', '/help'):
        _tg_send_chat(chat_id,
            "أوامر نبض:\n/status — ملخص الحالة\n/ping <name|ip> — فحص جهاز الآن\n/mute <name|ip> <1h|30m> — صيانة مؤقتة\n/unmute <name|ip> — إلغاء الصيانة")
        return
    if cmd == '/status':
        with _g('LOCK'):
            devs = [dict(d) for d in _g('DEVS').values()]
        up = sum(1 for d in devs if d.get('eff') == 'up')
        down = [d for d in devs if d.get('eff') in ('down', 'unreachable')]
        total = len(devs)
        avail = (up / total * 100.0) if total else 0.0
        lines = [f"📊 حالة نبض: {up}/{total} متاح ({avail:.1f}%)", f"المتوقف/غير متاح: {len(down)}"]
        for d in down[:10]:
            lines.append(f"- {d.get('name')} ({d.get('ip')})")
        if len(down) > 10:
            lines.append(f"... و {len(down)-10} آخرين")
        _tg_send_chat(chat_id, "\n".join(lines))
        return
    if cmd == '/ping':
        if not args:
            _tg_send_chat(chat_id, "الاستخدام: /ping <name|ip>")
            return
        target = ' '.join(args).strip()
        d = _find_device_by_name_or_ip(target)
        if not d:
            _tg_send_chat(chat_id, "لم أجد الجهاز في الجرد. /ping يقتصر على أجهزة نبض المراقبة.")
            return
        ip = d.get('ip')
        name = d.get('name')
        try:
            up, rtt_ms, loss, _minr, _maxr, _avg, _jitter = _g('ping')(ip)
        except Exception:
            up, rtt_ms, loss = False, None, 100
        if not up:
            _tg_send_chat(chat_id, f"❌ {name} ({ip}) لا يستجيب (loss={loss}%)")
        else:
            _tg_send_chat(chat_id, f"✅ {name} ({ip}) يعمل — {float(rtt_ms or 0):.0f} ms (loss={loss}%)")
        return
    if cmd in ('/mute', '/maintenance'):
        if not args:
            _tg_send_chat(chat_id, "الاستخدام: /mute <name|ip> <1h|30m|2d>")
            return
        dur_tok = args[-1] if len(args) > 1 else '1h'
        name_q = ' '.join(args[:-1]).strip() if len(args) > 1 else args[0]
        d = _find_device_by_name_or_ip(name_q)
        if not d:
            d = _find_device_by_name_or_ip(' '.join(args))
            dur_tok = '1h'
        if not d:
            _tg_send_chat(chat_id, "لم أجد الجهاز. استخدم الاسم أو IP.")
            return
        secs = _parse_duration_seconds(dur_tok, 3600)
        until = time.time() + secs
        with _g('LOCK'):
            dev = _g('DEVS').get(d['name'])
            if dev:
                dev['maint_until'] = until
        try:
            _g('db_exec')("INSERT INTO maintenance_windows(name,ip,starts_at,ends_at,reason,created_at) VALUES(?,?,?,?,?,?)",
                    (d['name'], d.get('ip', ''), time.time(), until, 'telegram mute', time.time()))
        except Exception:
            pass
        try:
            _g('DBM').upsert('maintenance', {'name': d['name'], 'until': until}, conflict='name')
        except Exception:
            pass
        _tg_send_chat(chat_id, f"🔕 تم وضع {d['name']} في صيانة لمدة {int(secs/60)} دقيقة.")
        return
    if cmd == '/unmute':
        if not args:
            _tg_send_chat(chat_id, "الاستخدام: /unmute <name|ip>")
            return
        d = _find_device_by_name_or_ip(' '.join(args))
        if not d:
            _tg_send_chat(chat_id, "لم أجد الجهاز.")
            return
        with _g('LOCK'):
            dev = _g('DEVS').get(d['name'])
            if dev:
                dev['maint_until'] = 0
        try:
            _g('db_exec')("DELETE FROM maintenance WHERE name=?", (d['name'],))
        except Exception:
            pass
        _tg_send_chat(chat_id, f"🔔 تم إلغاء صيانة {d['name']}.")
        return


def _tg_command_allowed(chat_id):
    """قائمة chat_ids فارغة تعني إغلاق الأوامر كلها، لا السماح للجميع."""
    return str(chat_id or "").strip() in _tg_allowed_chat_ids()


def _tg_allowed_chat_ids():
    return {str(c).strip() for c in (_g('CFG').get('telegram') or {}).get('chat_ids') or []
            if str(c).strip() and not str(c).strip().startswith("PUT_")}


def tg_command_loop():
    global TG_CMD_OFFSET
    if not (_g('CFG').get('telegram') or {}).get('token') and not os.environ.get("NABD_TELEGRAM_TOKEN", "").strip():
        return
    if not _tg_allowed_chat_ids():
        _g('log')('أوامر تيليجرام معطلة: telegram.chat_ids فارغة')
    _g('log')('Telegram command loop جاهز')
    while True:
        try:
            token = str((_g('CFG').get('telegram') or {}).get('token') or '').strip()
            if not token:
                time.sleep(10); continue
            r = requests.get(f"https://api.telegram.org/bot{token}/getUpdates",
                             params={'timeout': 20, 'offset': TG_CMD_OFFSET + 1}, timeout=30)
            data = r.json() if r.ok else {}
            for upd in (data.get('result') or []):
                TG_CMD_OFFSET = max(TG_CMD_OFFSET, int(upd.get('update_id') or 0))
                msg = upd.get('message') or upd.get('edited_message') or {}
                text = str(msg.get('text') or '').strip()
                chat = (msg.get('chat') or {})
                chat_id = str(chat.get('id') or '').strip()
                if not text.startswith('/') or not chat_id:
                    continue
                if not _tg_command_allowed(chat_id):
                    continue
                _handle_tg_command(chat_id, text)
        except Exception:
            time.sleep(5)
