# -*- coding: utf-8 -*-
# ruff: noqa: F821 -- الأسماء الحرة تُحلّ من فضاء أسماء nabd المحقون وقت التنفيذ
"""فحص ping لجهاز واحد مع قياس زمن الاستجابة.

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



def ping(*args, **kwargs):
    fn = _bind(_ping_impl)
    return fn(*args, **kwargs)


def _ping_impl(ip, timeout=None, samples=None, interval=None):
    """Enhanced ping with jitter and packet loss measurement.
    Returns: (up, rtt_ms, packet_loss, min_rtt, max_rtt, avg_rtt, jitter_ms)
    """
    timeout = PING_TIMEOUT if timeout is None else timeout
    samples = PING_SAMPLES if samples is None else samples
    interval = PING_INTERVAL if interval is None else interval
    samples_list = []
    for _i in range(samples):
        t0 = time.time()
        try:
            with socket.create_connection((ip, 80), timeout=timeout):
                rtt = (time.time() - t0) * 1000
                samples_list.append({"rtt": rtt, "lost": False})
        except (socket.timeout, ConnectionRefusedError, OSError):
            samples_list.append({"rtt": None, "lost": True})
        elapsed = time.time() - t0
        remaining = max(0, interval - elapsed)
        time.sleep(remaining)
    
    up = sum(1 for s in samples_list if not s["lost"]) > 0
    if not up:
        return False, 0, 100, 0, 0, 0, 0
    
    rtts = [s["rtt"] for s in samples_list if s["rtt"] is not None]
    packet_loss = (sum(1 for s in samples_list if s["lost"]) / len(samples_list)) * 100
    min_rtt = min(rtts) if rtts else 0
    max_rtt = max(rtts) if rtts else 0
    avg_rtt = sum(rtts) / len(rtts) if rtts else 0
    # Jitter = average absolute difference between consecutive RTTs
    if len(rtts) > 1:
        jitter = sum(abs(rtts[i] - rtts[i-1]) for i in range(1, len(rtts))) / (len(rtts) - 1)
    else:
        jitter = 0
    
    return True, round(avg_rtt, 1), round(packet_loss, 1), \
           round(min_rtt, 1), round(max_rtt, 1), round(avg_rtt, 1), round(jitter, 1)
