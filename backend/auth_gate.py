# -*- coding: utf-8 -*-
# ruff: noqa: F821 -- الأسماء الحرة تُحلّ من فضاء أسماء nabd المحقون وقت التنفيذ
"""بوابة المصادقة قبل كل طلب (جلسات، رموز، Basic، حظر المحاولات).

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



def _auth():
    fn = _bind(_auth_impl)
    return fn()


def _auth_impl():
    g.role = auth.ADMIN
    if request.path.startswith("/static/"):
        return None
    if request.endpoint in ("auth.welcome_page", "observability.healthz", "observability.favicon",
                            "observability.public_status_page", "observability.api_public_status",
                            "observability.api_widget_summary",
                            "pwa.manifest", "pwa.service_worker",
                            "pwa.icon", "pwa.icon_maskable",
                            "agents_ingest.api_agent_ingest",
                            "agents_ingest.api_agent_config",
                            "demo.enter", "demo.exit_demo"):
        return None
    if not _trusted_request_host():
        return Response("اسم المضيف غير مسموح به", 421)
    if os.environ.get("NABD_DEMO") == "1" or request.cookies.get("nabd_demo") == "1":
        # عرض تجريبي عام: دخول تلقائي كمشاهد وقراءة فقط، عدا تفضيلات
        # اللغة/الثيم وتسجيل الخروج. لا كلمات مرور ولا حسابات في الديمو.
        g.role = auth.VIEWER
        g.user = None
        if request.path == "/api/prefs" and request.method == "PUT":
            return None
        if auth.allowed(auth.VIEWER, request.method, request.path):
            return None
        return jsonify({"ok": False,
                        "error": "وضع العرض التجريبي للقراءة فقط"}), 403
    if (not DASH_PW or request.endpoint in ("auth.login_page", "auth.api_login",
                                            "passkeys.login_options",
                                            "passkeys.login_verify")
            or (request.endpoint or "").startswith("pwa.")):
        return None
    ip = request.remote_addr or "-"
    role = SESSIONS.role(request.cookies.get(_session_cookie()))
    if role:
        g.via = "session"
        g.user = SESSIONS.user(request.cookies.get(_session_cookie()))
    if not role:
        role = token_role(_bearer_token())   # تكاملات API برمز مستقل
        if role:
            g.via = "token"
    if not role:
        blocked = _blocked_reply(ip)
        if blocked:
            return blocked
        if BASIC_AUTH_ENABLED:
            basic = request.authorization     # للسكربتات وأدوات المراقبة
            if basic and basic.password is not None:
                role = auth.role_for(basic.password, DASH_PW, VIEWER_PW, OPERATOR_PW)
                if not role:
                    return _record_failure(ip) or Response("كلمة المرور خاطئة", 401)
                g.via = "basic"
                with AUTH_FAIL_LOCK:
                    AUTH_FAILS.pop(ip, None)
    if not role:
        if request.path in ("/", "/noc", "/kiosk"):
            nxt = request.full_path if request.query_string else request.path
            if nxt not in ("/", "/?", "/login"):
                from urllib.parse import quote
                return redirect("/login?next=" + quote(nxt, safe=""))
            return redirect("/login")
        return jsonify({"ok": False, "error": "سجّل الدخول أولاً"}), 401
    g.role = role
    if not auth.allowed(role, request.method, request.path):
        return jsonify({"ok": False, "error": "حسابك للمشاهدة فقط"}), 403
    return None
