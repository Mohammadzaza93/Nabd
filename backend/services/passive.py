# -*- coding: utf-8 -*-
# ruff: noqa: F821 -- الأسماء الحرة تُحلّ من فضاء أسماء nabd المحقون وقت التنفيذ
"""مستمع SNMP traps للمراقبة السلبية.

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



def _snmp_trap_listener(*args, **kwargs):
    fn = _bind(__snmp_trap_listener_impl)
    return fn(*args, **kwargs)


def __snmp_trap_listener_impl():
    pm = (CFG.get('passive_monitoring') or {}) if isinstance(CFG, dict) else {}
    cfg = (pm.get('traps') or {})
    host = str(cfg.get('host') or '0.0.0.0')
    port = _as_int(cfg.get('port', 1620), 1620, 1)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.bind((host, port))
    except Exception as e:
        log(f"SNMP trap listener تعذر البدء على {host}:{port}: {e}")
        return
    sock.settimeout(1.0)
    log(f"SNMP trap listener يعمل على UDP {host}:{port}")
    while True:
        try:
            data, addr = sock.recvfrom(16384)
        except socket.timeout:
            continue
        except Exception:
            time.sleep(0.2)
            continue
        PASSIVE_STATE['trap_packets'] = int(PASSIVE_STATE.get('trap_packets') or 0) + 1
        src = addr[0] if addr else ''
        # best-effort: extract printable strings
        text = ''.join(chr(b) if 32 <= b <= 126 or b in (9,10,13) else ' ' for b in data[:4000])
        text = ' '.join(text.split())
        # try to find OID-like pattern
        m = re.search(r'(1\.3\.6(?:\.\d+){2,20})', text)
        oid = m.group(1) if m else ''
        summary = f"SNMP trap/OID={oid} len={len(data)} {text[:300]}".strip()
        try:
            _handle_passive_event(src, 'snmp_trap', summary, None)
        except Exception as e:
            try:
                log(f"خطأ معالجة trap من {src}: {e}")
            except Exception:
                pass
