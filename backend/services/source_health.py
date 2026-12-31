# -*- coding: utf-8 -*-
# ruff: noqa: F821 -- الأسماء الحرة تُحلّ من فضاء أسماء nabd المحقون وقت التنفيذ
"""تحديث صحة مصادر الاكتشاف والمزامنة.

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



def _source_health_update(*args, **kwargs):
    fn = _bind(__source_health_update_impl)
    return fn(*args, **kwargs)


def __source_health_update_impl(source, result, *, interval=600, matched=0,
                          unmatched=0, aps=None):
    """يحدّث صحة مصدر عملاء ويضبط موعد المحاولة التالية مع تراجع عند الفشل."""
    now = time.time()
    entry = SOURCE_HEALTH.setdefault(source, {
        "source": source, "ok": True, "enabled": True, "last_attempt": None,
        "last_success": None, "since": None, "error": "", "error_code": "",
        "partial": False, "consecutive_failures": 0, "clients_seen": 0,
        "clients_matched": 0, "clients_unmatched": 0, "next_attempt_at": 0.0,
        "aps": []})
    entry["last_attempt"] = now
    entry["enabled"] = not result.get("disabled")
    entry["partial"] = bool(result.get("partial"))
    entry["clients_seen"] = len(result.get("clients") or [])
    entry["clients_matched"] = matched
    entry["clients_unmatched"] = unmatched
    if aps is not None:
        known = [a for a in entry.get("aps") or [] if a in DEVS]
        entry["aps"] = sorted(set(known) | set(aps))
    if result.get("ok"):
        entry.update({"ok": True, "last_success": now, "since": None,
                      "error": result.get("error") or "",
                      "error_code": result.get("error_code") or "",
                      "consecutive_failures": 0,
                      "next_attempt_at": now + max(60, interval)})
    else:
        failures = int(entry.get("consecutive_failures") or 0) + 1
        entry["consecutive_failures"] = failures
        entry["ok"] = False
        entry["error"] = str(result.get("error") or "فشل المصدر")[:300]
        entry["error_code"] = str(result.get("error_code") or "source_error")
        if not entry.get("since"):
            entry["since"] = now
        # تراجع أسّي بسقف ساعة مع jitter حتى لا نضرب مصدراً مريضاً.
        delay = min(3600, max(60, interval) * (2 ** min(failures - 1, 4)))
        entry["next_attempt_at"] = now + delay * random.uniform(0.85, 1.15)
    try:
        RUNTIME.source_health = SOURCE_HEALTH
    except Exception:
        pass
    return entry
