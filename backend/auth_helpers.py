# -*- coding: utf-8 -*-
# ruff: noqa: F821 -- الأسماء الحرة تُحلّ من فضاء أسماء nabd المحقون وقت التنفيذ
"""دوال المصادقة المساعدة: ترحيل كلمات المرور، الأدوار، حظر المحاولات.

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



def _migrate_password_hash(*args, **kwargs):
    fn = _bind(__migrate_password_hash_impl)
    return fn(*args, **kwargs)


def _trusted_request_host(*args, **kwargs):
    fn = _bind(__trusted_request_host_impl)
    return fn(*args, **kwargs)


def token_role(*args, **kwargs):
    fn = _bind(_token_role_impl)
    return fn(*args, **kwargs)


def _record_failure(*args, **kwargs):
    fn = _bind(__record_failure_impl)
    return fn(*args, **kwargs)


def _write_guard(*args, **kwargs):
    fn = _bind(__write_guard_impl)
    return fn(*args, **kwargs)


def __migrate_password_hash_impl(role, password):
    """يرحّل كلمة مرور قديمة (نص صريح) إلى تجزئة بعد دخول ناجح.

    يتجاهل الأدوار المعطّلة بمتغيرات البيئة (تبقى كما هي)، ويحدّث الإعدادات
    الحيّة مباشرة بدل `apply_runtime_config` حتى لا تُلغى الجلسات الأخرى.
    """
    global DASH_PW, VIEWER_PW, OPERATOR_PW
    field = _PASSWORD_FIELDS.get(role)
    env = _PASSWORD_ENV.get(role, "")
    if not field or os.environ.get(env) or os.environ.get(env + "_HASH"):
        return False
    with CFG_LOCK:
        stored = str((CFG.get("dashboard") or {}).get(field) or "")
    if not stored or not passwords.needs_upgrade(stored):
        return False
    if not passwords.verify_password(password, stored):
        return False
    hashed = passwords.hash_password(password)
    with CFG_LOCK:
        cfg = _normalize_config(CFG)
        cfg["dashboard"][field] = hashed
    try:
        save_config_file(cfg)
    except Exception as e:
        log(f"تعذر ترحيل كلمة مرور {role} إلى تجزئة: {e}")
        return False
    with CFG_LOCK:
        CFG.clear()
        CFG.update(cfg)
    if role == "admin":
        DASH_PW = hashed
    elif role == "viewer":
        VIEWER_PW = hashed
    else:
        OPERATOR_PW = hashed
    return True


def __trusted_request_host_impl():
    """يمنع هجمات DNS rebinding بقبول أسماء المضيف المعروفة فقط."""
    host = (request.host or "").strip().lower()
    if host.startswith("[") and "]" in host:
        name = host[1:host.index("]")]
    else:
        name = host.rsplit(":", 1)[0] if ":" in host else host
    if not name:
        return False
    # هجوم DNS rebinding يحتاج اسم نطاق، لذلك أي عنوان IP مباشر آمن. هذا يشمل
    # عنوان المضيف خلف Docker أو NAT الذي لا تستطيع الحاوية اكتشافه بنفسها.
    try:
        ipaddress.ip_address(name)
        return True
    except ValueError:
        pass
    # الديمو العام للقراءة فقط مقصود لأي زائر على أي دومين
    if os.environ.get("NABD_DEMO") == "1":
        return True
    allowed = {"localhost", socket.gethostname().lower()}
    allowed.add(str((CFG.get("dashboard") or {}).get("host") or "").strip().lower())
    # أسماء إضافية (نطاق خلف وكيل، اسم mDNS…) مفصولة بفواصل
    allowed.update(h.strip().lower() for h in
                   os.environ.get("NABD_ALLOWED_HOSTS", "").split(","))
    return name in allowed


def _token_role_impl(token):
    """دور رمز API صالح غير منتهٍ، أو None. يحدّث آخر استعمال."""
    if not token:
        return None
    digest = hashlib.sha256(token.encode("utf-8", "replace")).hexdigest()
    now = time.time()
    cached = TOKEN_ROLES.get(digest)
    if cached and cached[1] and cached[1] > now and now - cached[2] < 30:
        return cached[0]
    try:
        rows = db_exec("SELECT role, expires FROM api_tokens WHERE token_hash=?", (digest,))
    except Exception:
        return None
    if not rows:
        return None
    role, expires = rows[0]
    if expires and expires <= now:
        return None
    TOKEN_ROLES[digest] = (role, expires, now)
    try:
        db_exec("UPDATE api_tokens SET last_used=? WHERE token_hash=?", (now, digest))
    except Exception:
        pass
    return role


def __record_failure_impl(ip):
    """يعدّ محاولة بكلمة مرور خاطئة، ويعيد رد الحظر عند بلوغ الحد."""
    now = time.time()
    with AUTH_FAIL_LOCK:
        # تنظيف خفيف لذاكرة العناوين القديمة
        if len(AUTH_FAILS) > 500:
            for k in list(AUTH_FAILS):
                v = AUTH_FAILS[k]
                if v["until"] <= now and (not v["times"] or
                                          now - v["times"][-1] > AUTH_WINDOW_SECONDS):
                    AUTH_FAILS.pop(k, None)
        rec = AUTH_FAILS.setdefault(ip, {"until": 0.0, "times": deque()})
        times = rec["times"]
        times.append(now)
        while times and now - times[0] > AUTH_WINDOW_SECONDS:
            times.popleft()
        max_fails = RUNTIME.get_auth_max_fails() if RUNTIME is not None else AUTH_MAX_FAILS
        block_seconds = RUNTIME.get_auth_block_seconds() if RUNTIME is not None else AUTH_BLOCK_SECONDS
        if len(times) < max_fails:
            return None
        rec["until"] = now + block_seconds
        times.clear()
    log(f"حظر مؤقت للعنوان {ip} — محاولات دخول فاشلة متكررة")
    return _rate_limit_reply(rec)


def __write_guard_impl():
    if request.method in ("POST", "PUT", "PATCH") and not request.is_json:
        return jsonify({"ok": False, "error": "أرسل البيانات بصيغة JSON"}), 415
    origin = request.headers.get("Origin")
    if origin and urlparse(origin).netloc != request.host:
        return jsonify({"ok": False, "error": "طلب غير مسموح"}), 403
    # حماية CSRF إضافية: المتصفحات الحديثة ترسل Sec-Fetch-Site
    site = request.headers.get("Sec-Fetch-Site")
    if not origin and site and site not in ("same-origin", "none"):
        return jsonify({"ok": False, "error": "طلب غير مسموح"}), 403
    # CSRF مطلوب فقط لجلسات Cookie؛ Bearer وBasic لا يعتمدان على Cookie المتصفح.
    if request.method in ("POST", "PUT", "PATCH", "DELETE") and getattr(g, "via", "") == "session":
        expected = request.cookies.get(_csrf_cookie(), "")
        provided = request.headers.get("X-CSRF-Token", "")
        if (not expected or not provided or
                not hmac.compare_digest(str(expected), str(provided))):
            return jsonify({"ok": False, "error": "رمز CSRF مفقود أو غير صالح"}), 403
    return None
