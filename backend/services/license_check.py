# -*- coding: utf-8 -*-
# ruff: noqa: F821 -- الأسماء الحرة تُحلّ من فضاء أسماء nabd المحقون وقت التنفيذ
"""فحص حالة الترخيص والتنبيه عند تغيّرها.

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



def check_license_state(*args, **kwargs):
    fn = _bind(_check_license_state_impl)
    return fn(*args, **kwargs)


def _check_license_state_impl(now=None):
    """إنفاذ ناعم للترخيص: إشعار عند تغيّر الحالة فقط، بلا أي منع."""
    from license import current_license_assessment

    now = time.time() if now is None else float(now)
    assessed = current_license_assessment(len(DEVS), now=now)
    state = assessed.get("state")
    previous = LICENSE_STATE.get("state")
    LICENSE_STATE["state"] = state
    if not assessed.get("configured") or state == previous:
        return assessed
    warnings = assessed.get("warnings") or []
    if warnings:
        text = "\n".join(w.get("message", "") for w in warnings)
        try:
            notify(f"🔑 تنبيه ترخيص نبض\n{text}", "license")
        except Exception:
            pass
        try:
            log_event(now, "license", "-", f"license_{state}")
        except Exception:
            pass
    return assessed
