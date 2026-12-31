# -*- coding: utf-8 -*-
# ruff: noqa: F821 -- الأسماء الحرة تُحلّ من فضاء أسماء nabd المحقون وقت التنفيذ
"""تتبّع تغيّرات SNMP وفتح/إغلاق الحوادث المرتبطة.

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



def track_snmp_changes(*args, **kwargs):
    fn = _bind(_track_snmp_changes_impl)
    return fn(*args, **kwargs)


def _track_snmp_changes_impl(dev, previous, uptime, interfaces, now):
    """يسجل إعادة التشغيل وسقوط المنافذ وعودتها من مقارنة قراءتين."""
    name, ip = dev["name"], dev["ip"]
    before_up = (previous.get("sys") or {}).get("uptime_seconds")
    if before_up and uptime is not None and uptime < before_up:
        booted = now - uptime
        cause = "أعيد تشغيل الجهاز (انقطاع كهرباء أو إعادة تشغيل يدوية/تلقائية)"
        evidence = [f"مدة التشغيل صارت {fmt_dur(uptime)} بعد أن كانت {fmt_dur(before_up)}"]
        uid = open_incident(name, ip, "reboot", booted, cause, {"evidence": evidence})
        if uid:
            close_incidents(name, now, "reboot")
        try:
            # الانقطاع الذي انتهى بإعادة التشغيل يأخذ هذا الدليل
            for row in db_exec("SELECT uid FROM incidents WHERE name=? AND kind='device' "
                               "AND (ended IS NULL OR ended>=?) ORDER BY started DESC LIMIT 1",
                               (name, booted - 600)):
                update_incident(row[0], after_return=cause)
        except Exception as e:
            log(f"تعذر ربط إعادة التشغيل بالانقطاع: {e}")
        log_event(now, name, ip, "reboot")

    old = {r["name"]: r for r in (previous.get("interfaces") or [])}
    for row in interfaces:
        port = str(row.get("name"))
        before = old.get(row["name"])
        if row.get("oper") == 1:
            close_incidents(name, now, "port", port)
        elif before and before.get("oper") == 1:
            disabled = row.get("admin") == 2
            with LOCK:
                behind = [d["name"] for d in DEVS.values() if d["parent"] == name
                          and d.get("parent_port", "").lower() == port.lower()]
            evidence = [f"السرعة قبل السقوط: {before.get('speed') or '—'} Mbps",
                        f"أخطاء المنفذ: {row.get('in_errors') or 0} دخول / "
                        f"{row.get('out_errors') or 0} خروج"]
            if row.get("alias"):
                evidence.append(f"وصف المنفذ: {row['alias']}")
            open_incident(
                name, ip, "port", now,
                f"المنفذ {port} معطّل إدارياً" if disabled else
                f"انقطع الرابط على المنفذ {port}",
                {"evidence": evidence, "affected": behind,
                 "advice": ["فعّل المنفذ من إعدادات الجهاز"] if disabled else
                           ["تحقق من الكابل ومن الجهاز المتصل بالمنفذ"]},
                item=port)
