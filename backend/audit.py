# -*- coding: utf-8 -*-
# ruff: noqa: F821 -- الأسماء الحرة تُحلّ من فضاء أسماء nabd المحقون وقت التنفيذ
"""تسجيل عمليات الكتابة على API في سجل التدقيق.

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



def _audit_write(*args, **kwargs):
    fn = _bind(__audit_write_impl)
    return fn(*args, **kwargs)


def __audit_write_impl(resp):
    """يسجل كل عملية كتابة ناجحة على API في سجل التدقيق تلقائياً."""
    try:
        if (request.method in ("POST", "PUT", "DELETE")
                and 200 <= resp.status_code < 300
                and request.path.startswith("/api/")):
            parts = [p for p in request.path.split("/") if p]
            target = "/".join(parts[2:])[:200] if len(parts) > 2 else ""
            details = ""
            try:
                body = resp.get_json(silent=True)
            except Exception:
                body = None
            if isinstance(body, dict):
                for key in ("device", "name", "key", "message"):
                    if key not in body:
                        continue
                    val = body[key]
                    if isinstance(val, dict):
                        val = val.get("name") or val.get("ip") or ""
                    details = str(val)[:300]
                    break
            db_exec("INSERT INTO audit_log(ts,role,ip,action,target,details) "
                    "VALUES (?,?,?,?,?,?)",
                    (time.time(), str(getattr(g, "role", "") or ""),
                     request.remote_addr or "-",
                     (request.method + " " + request.path)[:120], target, details))
    except Exception as e:
        try:
            log(f"تعذر تسجيل التدقيق: {e}")
        except Exception:
            pass
    return resp
