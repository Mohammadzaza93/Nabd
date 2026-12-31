# -*- coding: utf-8 -*-
# ruff: noqa: F821 -- الأسماء الحرة تُحلّ من فضاء أسماء nabd المحقون وقت التنفيذ
"""فحوصات مساعدة: HTTP وTCP وتأثر الأجهزة الأبناء.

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



def check_http(*args, **kwargs):
    fn = _bind(_check_http_impl)
    return fn(*args, **kwargs)


def tcp_alive(*args, **kwargs):
    fn = _bind(_tcp_alive_impl)
    return fn(*args, **kwargs)


def affected_by(*args, **kwargs):
    fn = _bind(_affected_by_impl)
    return fn(*args, **kwargs)


def _check_http_impl(ip, port=80, timeout=None):
    """Check HTTP/HTTPS endpoint availability and basic responsiveness."""
    timeout = PING_TIMEOUT if timeout is None else timeout
    import ssl
    started = time.time()
    try:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        sock = socket.create_connection((ip, port), timeout=timeout)
        with sock:
            with context.wrap_socket(sock, server_hostname=ip) as ssock:
                ssock.settimeout(timeout)
                ssock.send(b"GET / HTTP/1.0\r\nHost: {}\r\n\r\n".format(ip).encode())
                ssock.recv(4096)
        return True, round((time.time() - started) * 1000, 1), "OK"
    except Exception as e:
        return False, 0, str(e)[:100]


def _tcp_alive_impl(ip, timeout=0.8):
    """أول منفذ TCP يرد (قبولاً أو رفضاً) يعني أن الجهاز حي رغم فشل ping."""
    def attempt(port):
        try:
            with socket.create_connection((ip, port), timeout=timeout):
                return port
        except ConnectionRefusedError:
            return port
        except OSError:
            return None
    with ThreadPoolExecutor(max_workers=len(TCP_PROBE_PORTS)) as ex:
        for port in ex.map(attempt, TCP_PROBE_PORTS):
            if port is not None:
                return port
    return None


def _affected_by_impl(name):
    count = 0
    for d in DEVS.values():
        if d["name"] == name or d["raw"] != "down":
            continue
        seen = set()
        parent = d["parent"]
        while parent and parent in DEVS and parent not in seen:
            if parent == name:
                count += 1
                break
            seen.add(parent)
            parent = DEVS[parent]["parent"]
    return count
