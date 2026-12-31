# -*- coding: utf-8 -*-
# ruff: noqa: F821 -- الأسماء الحرة تُحلّ من فضاء أسماء nabd المحقون وقت التنفيذ
"""لقطة المشاكل الحالية للوحة والتنبيهات.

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



def _problems_snapshot(*args, **kwargs):
    fn = _bind(__problems_snapshot_impl)
    return fn(*args, **kwargs)


def __problems_snapshot_impl():
    """لقطة مركز حل المشاكل: تنبيهات + تشخيصات مفتوحة + إنترنت + SNMP + إشارة ضعيفة."""
    diagnoses = {}
    try:
        for name, cause, details in db_exec(
                "SELECT name,cause,details FROM incidents "
                "WHERE kind='device' AND ended IS NULL"):
            try:
                found = json.loads(details or "{}")
            except ValueError:
                found = {}
            if isinstance(found, dict):
                found.setdefault("cause", cause or "")
                diagnoses[name] = found
    except Exception as e:
        log(f"تعذر جلب تشخيصات مركز حل المشاكل: {e}")
    weak = []
    try:
        for ap, mac, ip, label, since, missed, details in db_exec(
                "SELECT ap,mac,ip,name,since,missed,details FROM wifi_clients"):
            if missed is not None and missed >= LEFT_AFTER:
                continue
            try:
                info = json.loads(details or "{}")
            except ValueError:
                info = {}
            signal = info.get("signal") if isinstance(info, dict) else None
            if isinstance(signal, (int, float)) and signal < -75:
                weak.append({"ap": ap, "mac": mac, "ip": ip or "",
                             "name": label or mac, "signal": signal,
                             "since": since})
    except Exception as e:
        log(f"تعذر جلب عملاء الإشارة الضعيفة: {e}")
    return build_problems(
        active_alerts(), _devices_snapshot(), diagnoses=diagnoses,
        net=dict(NET), snmp_states=_states_snapshot(), weak_clients=weak,
        source_health=source_health_snapshot(),
        last_check=LAST_CYCLE.get("at") or None)
