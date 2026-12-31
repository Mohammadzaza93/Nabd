# -*- coding: utf-8 -*-
# ruff: noqa: F821 -- الأسماء الحرة تُحلّ من فضاء أسماء nabd المحقون وقت التنفيذ
"""حلقتا المراقبة والاكتشاف في الخلفية.

انتقلتا من nabd.py (تقسيم الملفات الكبيرة). تُنفَّذ شيفرتهما بفضاء أسماء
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



def monitor_loop():
    fn = _bind(_monitor_loop_impl)
    return fn()


def discover_loop():
    fn = _bind(_discover_loop_impl)
    return fn()


def _monitor_loop_impl():
    from backend.services.orchestrator import monitor_loop as _ml
    def _periodic_checks():
        check_network_security()
        try:
            check_service_quality()
        except Exception as e:
            log(f"خطأ في فحص جودة الخدمة: {e}")
        try:
            check_ssh_host_metrics(force=False)
        except Exception as e:
            log(f"خطأ في مراقبة SSH للخوادم: {e}")
        try:
            check_expiry_monitor(force=False)
        except Exception as e:
            log(f"خطأ في فحص انتهاء الشهادات/النطاقات: {e}")
        try:
            check_license_state()
        except Exception as e:
            log(f"خطأ في فحص حالة الترخيص: {e}")
        try:
            check_anomaly_detection(force=False)
        except Exception as e:
            log(f"خطأ في كشف الشذوذ: {e}")
        try:
            check_auto_remediation()
        except Exception as e:
            log(f"خطأ في الاستجابة التلقائية: {e}")
        try:
            check_agents_offline()
        except Exception as e:
            log(f"خطأ في فحص الوكلاء: {e}")
        try:
            run_config_backups(force=False)
        except Exception as e:
            log(f"خطأ في نسخ إعدادات الأجهزة: {e}")
        try:
            maybe_send_scheduled_report()
        except Exception as e:
            log(f"خطأ في إرسال التقرير المجدول: {e}")

    return _ml(
        apply_maintenance_schedules=apply_maintenance_schedules,
        cycle_fn=cycle, bump_status=bump_status, record_samples=record_samples,
        prune_events=prune_events, prune_samples=prune_samples, dbm=DBM, log=log,
        hb_hour_get=lambda: HB_HOUR, lock=LOCK, devs=DEVS,
        smart_summary_text=smart_summary_text, fmt_dur=fmt_dur, notify=notify,
        last_cycle=LAST_CYCLE, interval_get=lambda: RUNTIME.get_interval(),
        security_check=_periodic_checks)


def _discover_loop_impl():
    time.sleep(20)
    last = 0.0
    while True:
        try:
            disc_on = RUNTIME.get_disc_on() if RUNTIME is not None else DISC_ON
            mins = _as_float(DISC.get("auto_minutes", 30), 30, 0)
            if disc_on and mins > 0 and (last == 0 or time.time() - last >= mins * 60):
                last = time.time()
                new = run_discovery()
                if new:
                    for c in new:
                        log_event(time.time(), c["name"], c["ip"], "new_device")
                    names = "، ".join(f"{c['name']} ({c['ip']})" for c in new[:10]) + (" ..." if len(new) > 10 else "")
                    notify(f"🆕 اكتُشف {len(new)} جهاز جديد وأُضيف للمراقبة\n{names}", "new_device")
        except Exception as e:
            log(f"خطأ في الاكتشاف التلقائي: {e}")
        try:
            # عملاء الواي فاي من RouterOS API كل 10 دقائق (مجاني بالكامل)
            disc_on = RUNTIME.get_disc_on() if RUNTIME is not None else DISC_ON
            ros_next = (SOURCE_HEALTH.get("routeros") or {}).get("next_attempt_at") or 0
            if disc_on and time.time() >= ros_next:
                LAST_ROS_WIFI["at"] = time.time()
                n = routeros_wifi_sync()
                if n:
                    log(f"RouterOS: حُدّث {n} عميل واي فاي")
        except Exception as e:
            log(f"تعذر جلب عملاء RouterOS: {e}")
        try:
            unifi = CFG.get("unifi") if isinstance(CFG, dict) else None
            unifi_next = (SOURCE_HEALTH.get("unifi") or {}).get("next_attempt_at") or 0
            if (isinstance(unifi, dict) and unifi.get("enabled")
                    and time.time() >= unifi_next):
                LAST_UNIFI_WIFI["at"] = time.time()
                n = unifi_wifi_sync()
                if n:
                    log(f"UniFi: حُدّث {n} عميل واي فاي")
        except Exception as e:
            log(f"تعذر جلب عملاء UniFi: {e}")
        time.sleep(10)
