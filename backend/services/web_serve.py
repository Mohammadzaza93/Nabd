# -*- coding: utf-8 -*-
# ruff: noqa: F821 -- الأسماء الحرة تُحلّ من فضاء أسماء nabd المحقون وقت التنفيذ
"""تشغيل خادم الويب والإشراف عليه وتحذيرات الأمان عند الإقلاع.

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



def web_supervisor(*args, **kwargs):
    fn = _bind(_web_supervisor_impl)
    return fn(*args, **kwargs)


def _serve_web_once(*args, **kwargs):
    fn = _bind(__serve_web_once_impl)
    return fn(*args, **kwargs)


def _security_warnings(*args, **kwargs):
    fn = _bind(__security_warnings_impl)
    return fn(*args, **kwargs)


def _web_supervisor_impl():
    """يعيد تشغيل اللوحة عند خطأ غير متوقع دون إيقاف Collector والتنبيهات."""
    restarts = 0
    while True:
        try:
            _serve_web_once()
            return
        except OSError as e:  # منفذ مشغول أو عنوان غير صالح — لا داعي لإعادة المحاولة
            log(f"تعذر تشغيل اللوحة على المنفذ {DASH_PORT}: {e}")
            return
        except Exception as e:
            restarts += 1
            log(f"خطأ غير متوقع في اللوحة ({restarts}): {e} — إعادة التشغيل")
            if restarts >= 10:
                log("تجاوزت عدد محاولات إعادة تشغيل اللوحة؛ أوقف الخدمة ريثما يُراجع السجل.")
                return
            time.sleep(2)


def __serve_web_once_impl():
    """تشغيل خادم الويب دون معرفة بقية الخدمات."""
    if TLS_CERT and TLS_KEY:
        # waitress لا يدعم TLS، فنستعمل خادم werkzeug متعدد المسارات عند تفعيل HTTPS
        from werkzeug.serving import run_simple
        run_simple(DASH_HOST, DASH_PORT, app, threaded=True, use_reloader=False,
                   ssl_context=(TLS_CERT, TLS_KEY))
        return
    try:
        from waitress import serve
    except ImportError:
        app.run(host=DASH_HOST, port=DASH_PORT, threaded=True, use_reloader=False)
    else:
        serve(app, host=DASH_HOST, port=DASH_PORT, threads=32, connection_limit=200, channel_timeout=120)


def __security_warnings_impl():
    """تحذيرات إعدادات غير آمنة — تُطبع عند بدء التشغيل فقط."""
    try:
        pg = DBM.pg or {}
        host = str(pg.get("host") or "").strip()
        sslmode = str(pg.get("sslmode") or "").strip().lower()
        external = host and host not in ("127.0.0.1", "localhost", "::1", "db")
        if DBM.driver == "postgres" and external and sslmode in ("", "disable"):
            log("تحذير أمني: PostgreSQL على خادم خارجي بلا تشفير (sslmode=disable). "
                "استخدم require أو verify-full في الإنتاج.")
        community = str((SNMP or {}).get("community") or "").strip()
        if community == "public":
            log("تحذير أمني: SNMP community = public. استخدم مجتمعاً خاصاً للقراءة فقط "
                "أو SNMPv3 إن كان جهازك يدعمه.")
    except Exception as e:
        log(f"تعذر فحص تحذيرات الأمان: {e}")
