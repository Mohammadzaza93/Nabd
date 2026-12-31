# -*- coding: utf-8 -*-
# ruff: noqa: F821 -- الأسماء الحرة تُحلّ من فضاء أسماء nabd المحقون وقت التنفيذ
"""مستمع Syslog وتحليل رسائله ومعالجة أحداثه.

انتقلت من nabd.py (تقسيم الملفات الكبيرة). تُنفَّذ شيفرتها بفضاء أسماء
nabd نفسه عبر configure(namespace=...) حتى تقرأ الحالة الحية دائماً.
"""
import types

_NAMESPACE = None


def configure(*, namespace):
    global _NAMESPACE
    _NAMESPACE = namespace

def _bind(impl):
    """يربط شيفرة التنفيذ بفضاء أسماء nabd مع الحفاظ على القيم الافتراضية."""
    fn = types.FunctionType(impl.__code__, _NAMESPACE(), impl.__name__,
                            impl.__defaults__)
    fn.__kwdefaults__ = impl.__kwdefaults__
    return fn



def _parse_syslog_message(*args, **kwargs):
    fn = _bind(__parse_syslog_message_impl)
    return fn(*args, **kwargs)


def _handle_passive_event(*args, **kwargs):
    fn = _bind(__handle_passive_event_impl)
    return fn(*args, **kwargs)


def _syslog_listener(*args, **kwargs):
    fn = _bind(__syslog_listener_impl)
    return fn(*args, **kwargs)


def __parse_syslog_message_impl(data):
    msg = (data or b'').decode('utf-8', errors='replace').strip()
    pri = None
    sev = None
    facility = None
    rest = msg
    if rest.startswith('<'):
        end = rest.find('>')
        if end > 1:
            try:
                pri = int(rest[1:end])
                facility = pri // 8
                sev = pri % 8
                rest = rest[end+1:].strip()
            except Exception:
                pass
    # strip timestamp/host prefix loosely
    # RFC3164: <pri>Mmm dd hh:mm:ss host tag: msg
    parts = rest.split(' ', 4)
    host = None
    body = rest
    if len(parts) >= 5 and ':' in parts[3]:
        # likely month day time host rest
        host = parts[3]
        body = ' '.join(parts[4:]).strip()
    elif len(parts) >= 4 and ':' in parts[2]:
        host = parts[2]
        body = ' '.join(parts[3:]).strip()
    return {"raw": msg[:2000], "message": body[:1000], "host": host, "priority": pri, "severity": sev, "facility": facility}


def __handle_passive_event_impl(source, kind, message, severity_hint=None):
    name = _device_name_by_ip(source)
    now = time.time()
    etype = kind
    msg = str(message or '').strip()[:1000]
    PASSIVE_STATE["last_event"] = {"ts": now, "source": source, "name": name, "kind": kind, "message": msg[:300]}
    try:
        log_event(now, name, source or '-', etype)
    except Exception:
        pass
    try:
        log(f"[{kind}] {name} ({source}): {msg[:240]}")
    except Exception:
        pass
    pm = (CFG.get('passive_monitoring') or {}) if isinstance(CFG, dict) else {}
    kw = _passive_should_alert(msg, pm)
    # severity from syslog: 0-3 critical-ish
    critical = bool(kw) or (isinstance(severity_hint, int) and severity_hint <= 3)
    if critical:
        label = f"كلمة مفتاحية: {kw}" if kw else f"severity={severity_hint}"
        try:
            notify(f"📥 حدث فوري ({kind}) من {name} ({source})\n{msg[:500]}\n{label}", "passive")
        except Exception:
            pass


def __syslog_listener_impl():
    pm = (CFG.get('passive_monitoring') or {}) if isinstance(CFG, dict) else {}
    cfg = (pm.get('syslog') or {})
    host = str(cfg.get('host') or '0.0.0.0')
    port = _as_int(cfg.get('port', 5140), 5140, 1)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.bind((host, port))
    except Exception as e:
        log(f"Syslog listener تعذر البدء على {host}:{port}: {e}")
        return
    sock.settimeout(1.0)
    log(f"Syslog listener يعمل على UDP {host}:{port}")
    while True:
        try:
            data, addr = sock.recvfrom(8192)
        except socket.timeout:
            continue
        except Exception:
            time.sleep(0.2)
            continue
        PASSIVE_STATE['syslog_packets'] = int(PASSIVE_STATE.get('syslog_packets') or 0) + 1
        src = addr[0] if addr else ''
        try:
            parsed = _parse_syslog_message(data)
            _handle_passive_event(src, 'syslog', parsed.get('message') or parsed.get('raw') or '', parsed.get('severity'))
        except Exception as e:
            try:
                log(f"خطأ معالجة syslog من {src}: {e}")
            except Exception:
                pass
