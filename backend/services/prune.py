# -*- coding: utf-8 -*-
# ruff: noqa: F821 -- الأسماء الحرة تُحلّ من فضاء أسماء nabd المحقون وقت التنفيذ
"""تقليم العينات والأحداث القديمة.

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



def prune_samples(*args, **kwargs):
    fn = _bind(_prune_samples_impl)
    return fn(*args, **kwargs)


def prune_events(*args, **kwargs):
    fn = _bind(_prune_events_impl)
    return fn(*args, **kwargs)


def _prune_samples_impl():
    """يضغط القديم إلى متوسطات ساعية ثم ينظف السجلات المساندة."""
    days = RUNTIME.get_metrics_keep_days() if RUNTIME is not None else METRICS_KEEP_DAYS
    cutoff = time.time() - days * 86400
    try:
        if METRICS_ROLLUP_ON and RETENTION is not None:
            RETENTION.compact(DBM)
        else:
            db_exec("DELETE FROM samples WHERE ts < ?", (cutoff,))
            db_exec("DELETE FROM sensor_samples WHERE ts < ?", (cutoff,))
        db_exec("DELETE FROM alert_acks WHERE at < ?", (cutoff,))
        db_exec("DELETE FROM maintenance WHERE until < ?", (time.time() - 86400,))
        db_exec("DELETE FROM maintenance_log WHERE ended < ?", (cutoff,))
    except Exception as e:
        log(f"تعذر تنظيف سجل القياسات: {e}")


def _prune_events_impl():
    days = RUNTIME.get_events_keep_days() if RUNTIME is not None else EVENTS_KEEP_DAYS
    cutoff = time.time() - days * 86400
    try:
        db_exec("DELETE FROM events WHERE ts < ?", (cutoff,))
        db_exec("DELETE FROM incidents WHERE ended IS NOT NULL AND ended < ?", (cutoff,))
        db_exec("DELETE FROM wifi_clients WHERE last_seen < ?", (cutoff,))
        db_exec("DELETE FROM audit_log WHERE ts < ?", (cutoff,))
        db_exec("DELETE FROM notification_outbox WHERE status IN ('sent','dead','dropped') AND updated_at < ?", (cutoff,))
        # ننسى غير المعروف الذي لم يعد له أثر، ونُبقي ما سمّاه المستخدم
        db_exec("DELETE FROM known_macs WHERE known=0 AND first_seen < ? "
                "AND mac NOT IN (SELECT mac FROM wifi_clients)", (cutoff,))
    except Exception as e:
        log(f"تعذر تنظيف الأحداث القديمة: {e}")
