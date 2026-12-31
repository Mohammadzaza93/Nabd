# -*- coding: utf-8 -*-
# ruff: noqa: F821 -- الأسماء الحرة تُحلّ من فضاء أسماء nabd المحقون وقت التنفيذ
"""نقطة دخول نبض: أوامر CLI وبدء الحلقات والخادم.

انتقلت من nabd.py (تقسيم الملفات الكبيرة). تُنفَّذ شيفرتها بفضاء أسماء
nabd نفسه عبر configure(namespace=...).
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



def main():
    fn = _bind(_main_impl)
    return fn()


def _main_impl():
    bootstrap()
    if "--setup" in sys.argv:
        return cmd_setup()
    if "--chat-id" in sys.argv:
        return cmd_chat_id()
    if "--test" in sys.argv:
        return cmd_test()
    if "--check" in sys.argv:
        return cmd_check()
    if "--db-health" in sys.argv:
        return cmd_db_health()
    if "--discover" in sys.argv:
        return cmd_discover()
    if "--scan" in sys.argv:
        return cmd_scan()

    DBM.on_event = log
    init_db()
    DEVS.update(load_devices())
    if os.environ.get("NABD_DEMO") == "1" and not DEVS:
        from backend.services.demo import seed_demo
        seeded = seed_demo(add_device, list(DEVS))
        DEVS.update(load_devices())
        log(f"وضع العرض التجريبي: زُرع {seeded} جهاز عيّنة.")
    if not DEVS:
        log("لا توجد أجهزة بعد — أضفها من اللوحة بزر «＋ إضافة جهاز».")
        if not os.path.exists(DEVICES_PATH):
            try:
                _write_csv_rows([], list(CSV_FIELDS))
            except OSError as e:
                log(f"تعذر إنشاء devices.csv: {e}")

    tg_on = RUNTIME.get_tg_on() if RUNTIME is not None else TG_ON
    if not tg_on:
        log("تنبيه: تيليجرام غير مفعّل (أكمل config.yaml). الإشعارات ستظهر في هذه النافذة فقط.")
    if not DASH_PW and DASH_HOST in ("0.0.0.0", "::"):
        log("تحذير: لوحة التحكم مفتوحة لكل من يصل للشبكة بدون كلمة مرور. عيّن dashboard.password.")
    _security_warnings()

    threading.Thread(target=db_watchdog_loop, daemon=True, name="db-watchdog").start()
    threading.Thread(target=tg_worker, daemon=True, name="telegram").start()
    threading.Thread(target=email_worker, daemon=True, name="email").start()
    threading.Thread(target=webhook_worker, daemon=True, name="webhook").start()
    threading.Thread(target=sms_worker, daemon=True, name="sms").start()
    threading.Thread(target=monitor_loop, daemon=True, name="monitor").start()
    threading.Thread(target=discover_loop, daemon=True, name="discover").start()
    threading.Thread(target=scan_loop, daemon=True, name="scan").start()
    threading.Thread(target=snmp_loop, daemon=True, name="snmp").start()
    threading.Thread(target=tg_command_loop, daemon=True, name="telegram-commands").start()
    try:
        start_passive_monitoring()
    except Exception as e:
        log(f"تعذر بدء المراقبة السلبية: {e}")
    notify(f"🚀 بدأ نبض العمل — يراقب {len(DEVS)} جهاز\nالوقت: {now_str()}")

    scheme = "https" if (TLS_CERT and TLS_KEY) else "http"
    log(f"لوحة التحكم: {scheme}://localhost:{DASH_PORT}")
    for ip in lan_ips():
        log(f"              {scheme}://{ip}:{DASH_PORT}")
    web = threading.Thread(target=web_supervisor, daemon=False, name="web")
    web.start()
    while web.is_alive():
        try:
            web.join(1)
        except KeyboardInterrupt:
            break
