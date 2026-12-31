# -*- coding: utf-8 -*-
# ruff: noqa: F821 -- الأسماء الحرة تُحلّ من فضاء أسماء nabd المحقون وقت التنفيذ
"""الحوادث: فتح وتحديث وإغلاق وإقرار التنبيهات.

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



def ack_alert(*args, **kwargs):
    fn = _bind(_ack_alert_impl)
    return fn(*args, **kwargs)


def open_incident(*args, **kwargs):
    fn = _bind(_open_incident_impl)
    return fn(*args, **kwargs)


def update_incident(*args, **kwargs):
    fn = _bind(_update_incident_impl)
    return fn(*args, **kwargs)


def close_incidents(*args, **kwargs):
    fn = _bind(_close_incidents_impl)
    return fn(*args, **kwargs)


def _ack_alert_impl(key, ack=True, status="acknowledged", note="", name=""):
    key = str(key or "").strip()
    if not key:
        return False
    if not ack:
        db_exec("DELETE FROM alert_acks WHERE key=?", (key,))
        return True
    status = str(status or "acknowledged").strip().lower()
    if status not in ACK_STATUSES:
        status = "acknowledged"
    note = str(note or "").strip()[:500]
    name = str(name or "").strip()[:200]
    now = time.time()
    try:
        DBM.upsert("alert_acks",
                   {"key": key, "name": name, "status": status, "note": note,
                    "at": now, "updated_at": now},
                   conflict="key")
    except Exception:
        # توافق مع قواعد بيانات قديمة جداً
        DBM.upsert("alert_acks", {"key": key, "name": name, "at": now}, conflict="key")
    return True


def _open_incident_impl(name, ip, kind, started, cause, details, item=""):
    """يفتح انقطاعاً جديداً، أو يعيد معرّف المفتوح لنفس الجهاز/المنفذ."""
    with INCIDENT_LOCK:
        try:
            rows = db_exec("SELECT uid FROM incidents WHERE name=? AND kind=? AND item=? "
                           "AND ended IS NULL", (name, kind, item))
            if rows:
                return rows[0][0]
            uid = uuid.uuid4().hex
            db_exec("INSERT INTO incidents(uid,name,ip,kind,item,started,ended,cause,details) "
                    "VALUES (?,?,?,?,?,?,?,?,?)",
                    (uid, name, ip, kind, item, started, None, cause,
                     json.dumps(details, ensure_ascii=False)))
            return uid
        except Exception as e:
            log(f"تعذر تسجيل انقطاع {name}: {e}")
            return None


def _update_incident_impl(uid, cause=None, **extra):
    with INCIDENT_LOCK:
        try:
            rows = db_exec("SELECT cause,details FROM incidents WHERE uid=?", (uid,))
            if not rows:
                return
            details = json.loads(rows[0][1] or "{}")
            details.update(extra)
            db_exec("UPDATE incidents SET cause=?, details=? WHERE uid=?",
                    (cause or rows[0][0], json.dumps(details, ensure_ascii=False), uid))
        except Exception as e:
            log(f"تعذر تحديث الانقطاع: {e}")


def _close_incidents_impl(name, ended, kind=None, item=None):
    sql, args = "UPDATE incidents SET ended=? WHERE name=? AND ended IS NULL", [ended, name]
    if kind:
        sql += " AND kind=?"
        args.append(kind)
    if item is not None:
        sql += " AND item=?"
        args.append(item)
    with INCIDENT_LOCK:
        try:
            db_exec(sql, tuple(args))
        except Exception as e:
            log(f"تعذر إغلاق انقطاع {name}: {e}")
