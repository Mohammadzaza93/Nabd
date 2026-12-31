# -*- coding: utf-8 -*-
# ruff: noqa: F821 -- الأسماء الحرة تُحلّ من فضاء أسماء nabd المحقون وقت التنفيذ
"""إنشاء تطبيق Flask وربط الخطافات والمسارات.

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



def _init_app(*args, **kwargs):
    fn = _bind(__init_app_impl)
    return fn(*args, **kwargs)


def __init_app_impl():
    """ينشئ تطبيق Flask ويسجّل Blueprints والخطافات مرة واحدة فقط."""
    global app, PAGE, _APP_READY
    if _APP_READY:
        return app
    app = create_app(runtime=RUNTIME, app_name=__name__)
    app.before_request(_auth)
    app.after_request(_headers)
    _register_nabd_blueprints(app, runtime=RUNTIME)
    app.after_request(_audit_write)
    # يثبّت رقم الإصدار في روابط CSS/JS: كل تعديل يغيّر الرابط فيتجاوز الكاش
    def _stamp(html):
        for name in ("app.css", "app.js", "features.js", "i18n.js", "boot.js", "login.js",
                     "login.css", "marketing.css", "plans.css",
                     "vendor/bootstrap.rtl.min.css",
                     "vendor/bootstrap.bundle.min.js",
                     "qrcode.min.js"):
            html = html.replace(name.split("/")[-1] + "?v=__V__",
                                name.split("/")[-1] + "?v=" + _static_ver(name))
        return html

    PAGE = _stamp(PAGE)
    try:
        import web.pages as _wp
        _wp.PAGE = PAGE
        _wp.LOGIN_PAGE = _stamp(_wp.LOGIN_PAGE)
        _wp.MARKETING_PAGE = _stamp(_wp.MARKETING_PAGE)
        try:
            import backend.api.auth as _auth_mod
            _auth_mod.LOGIN_PAGE = _wp.LOGIN_PAGE
            _auth_mod.MARKETING_PAGE = _wp.MARKETING_PAGE
        except Exception:
            pass
    except Exception:
        pass
    _APP_READY = True
    return app
