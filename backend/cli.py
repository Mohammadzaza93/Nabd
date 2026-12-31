# -*- coding: utf-8 -*-
"""أوامر سطر الأوامر: الإعداد التفاعلي والفحص والاختبار وصحة القاعدة.

انتقلت من nabd.py (تقسيم الملفات الكبيرة). حالة التطبيق تُقرأ عبر
configure(get=...) من فضاء أسماء nabd عند كل استدعاء.
"""
import copy
import os
import re
import secrets

import requests

from backend.config import _as_float, _as_int

_GET = None


def configure(*, get):
    global _GET
    _GET = get


def _g(name):
    return _GET(name)


def _ask(label, default=""):
    default = "" if default is None else str(default)
    suffix = f" [{default}]" if default else ""
    try:
        ans = input(f"{label}{suffix}: ").strip()
    except EOFError:
        return default
    return ans if ans else default


def _ask_yes(label, default=True):
    ans = _ask(label + " (نعم/لا)", "نعم" if default else "لا").strip().lower()
    return ans in ("", "نعم", "ن", "y", "yes", "1", "true", "أجل", "صحيح")


def _ask_ip(label, default=""):
    while True:
        value = _ask(label, default)
        if _g('valid_ip')(value):
            return value
        print("  عنوان غير صالح. مثال: 192.168.1.10")


def _valid_subnet(prefix):
    parts = str(prefix).split(".")
    return len(parts) == 3 and all(p.isdigit() and 0 <= int(p) <= 255 for p in parts)



def cmd_setup():
    print("=" * 56)
    print(" إعداد نبض — ستدخل عناوين أجهزتك بنفسك")
    print("=" * 56)
    print("اترك أي حقل فارغاً لتخطيه. كل شيء قابل للتعديل لاحقاً من اللوحة.\n")
    local = _g('local_subnets')()

    print("— لوحة التحكم —")
    where = _ask("فتح اللوحة على (1) الشبكة  أو  (2) هذا الجهاز فقط", "1")
    host = "127.0.0.1" if where.strip() in ("2", "هذا الجهاز", "محلي") else "0.0.0.0"
    port = _ask("منفذ اللوحة", str(_g('DASH_PORT')))
    try:
        port = min(65535, max(1, int(port)))
    except (TypeError, ValueError):
        port = 8080
    pw = _ask("كلمة مرور اللوحة (فارغة = بدون كلمة مرور)", "")
    if not pw and _ask_yes("توليد كلمة مرور عشوائية تلقائياً؟", True):
        pw = secrets.token_urlsafe(12)
        print(f"  كلمة المرور: {pw}")

    print("\n— تيليجرام (اختياري) —")
    env_token = os.environ.get("NABD_TELEGRAM_TOKEN", "").strip()
    token_from_env = bool(env_token)
    if token_from_env:
        token = ""
        print("  سيُستخدم التوكن من المتغير NABD_TELEGRAM_TOKEN.")
    else:
        token = _ask("توكن بوت تيليجرام (فارغ = تعطيل الإشعارات)", "")
    chat = _ask("chat_id (فارغ = تعطيل الإشعارات)", "" if not _g('CHATS') else _g('CHATS')[0])
    chats = [chat] if chat and not chat.startswith("PUT_") else []

    print("\n— الشبكات —")
    auto_hint = ",".join(local)
    sub = _ask("شبكات الفحص الذاتي مثل 192.168.1,10.0.0 (فارغ = تلقائي)", auto_hint)
    subnets = []
    for item in re.split(r"[,،\s]+", sub):
        prefix = _g('subnet_prefix')(item)
        if not prefix:
            continue
        if _valid_subnet(prefix):
            subnets.append(prefix)
        else:
            print(f"  تجاهلت شبكة غير صالحة: {item}")

    print("\n— الراوتر والاكتشاف التلقائي (اختياري) —")
    router_ip = _ask("عنوان الراوتر (فارغ = بدون اكتشاف تلقائي)", "")
    disc_host, disc_user, disc_pw = "", "nabd", ""
    disc_port = _as_int(_g('_DR').get("port", 8728), 8728, 1)
    disc_minutes = _as_float(_g('DISC').get("auto_minutes", 30), 30, 0)
    if router_ip:
        if not _g('valid_ip')(router_ip):
            print("  عنوان غير صالح — تم تعطيل الاكتشاف التلقائي.")
            router_ip = ""
        else:
            disc_host = router_ip
            disc_user = _ask("مستخدم الراوتر (قراءة فقط)", str(_g('_DR').get("user") or "nabd"))
            disc_pw = _ask("كلمة مرور مستخدم الراوتر", "")
            if not disc_pw:
                print("  بدون كلمة مرور لن يعمل الاكتشاف التلقائي.")
            disc_port = _as_int(_ask("منفذ API الراوتر", str(disc_port)), 8728, 1)
            disc_minutes = _as_float(_ask("إعادة الاكتشاف كل كم دقيقة (0 = إيقاف)", "30"), 30, 0)

    print("\n— أجهزة المراقبة —")
    rows = []
    existing_rows, existing_fields = _g('_read_csv_rows')()
    if existing_rows:
        print(f"لديك {len(existing_rows)} جهاز محفوظ حالياً.")
        if _ask_yes("الاحتفاظ بها وإضافة عناوين جديدة؟", True):
            for r in existing_rows:
                if _g('valid_ip')(str(r.get("ip") or "")):
                    rows.append(r)
        else:
            print("  ستبدأ بقائمة جديدة، وستُحفظ نسخة احتياطية من القديمة.")
    print("أدخل الأجهزة واحداً واحداً. اترك الاسم فارغاً للانتهاء.")
    while True:
        while True:
            name = _ask(f"اسم الجهاز {len(rows) + 1}")
            if not name:
                break
            if any((r.get("name") or "").strip().lower() == name.lower() for r in rows):
                print("  الاسم مستخدم، اختر اسماً آخر.")
                continue
            break
        if not name:
            break
        ip = _ask_ip("عنوان IP")
        if any((r.get("ip") or "").strip() == ip for r in rows):
            print("  هذا العنوان مضاف مسبقاً — تم تجاهل الجهاز.")
        else:
            kinds = "router, internet, isp, switch, dvr, camera, server, wifi, device"
            kind = _ask(f"النوع ({kinds})", "device").lower()
            default_parent = next((r["name"] for r in rows
                                   if (r.get("kind") or "").lower() == "router"), "")
            parent = _ask("يتبع أي جهاز؟ (اختياري)", default_parent)
            group = _ask("المجموعة", "عام")
            rows.append({"name": name, "ip": ip, "kind": kind or "device",
                         "parent": parent, "group": group or "عام"})
            print(f"  أُضيف: {name} ({ip})")
        if not _ask_yes("إضافة جهاز آخر؟", True):
            break

    if not rows:
        print("\nلم تُدخل أي جهاز. لم أغيّر أي ملف.")
        return

    with _g('CFG_LOCK'):
        cur_snmp = copy.deepcopy(_g('CFG').get("snmp") or {})
        cur_email = copy.deepcopy(_g('CFG').get("email") or {})
        cur_notif = copy.deepcopy(_g('CFG').get("notifications") or {})
        cur_metrics = copy.deepcopy(_g('CFG').get("metrics") or {})
        cur_webhook = copy.deepcopy(_g('CFG').get("webhook") or {})
    new_cfg = {
        "telegram": {"token": token, "chat_ids": chats},
        "_token_note": ("يُقرأ من NABD_TELEGRAM_TOKEN" if token_from_env
                        else "توكن البوت من BotFather (أو المتغير NABD_TELEGRAM_TOKEN)"),
        "notifications": {k: bool(cur_notif.get(k, True)) for k in _g('NOTIF_KEYS')},
        "check_interval": _g('RUNTIME').get_interval() if _g('RUNTIME') is not None else _g('INTERVAL'),
        "fail_threshold": _g('RUNTIME').get_thresh() if _g('RUNTIME') is not None else _g('THRESH'),
        "workers": _g('RUNTIME').get_workers() if _g('RUNTIME') is not None else _g('WORKERS'),
        "events_retention_days": _g('RUNTIME').get_events_keep_days() if _g('RUNTIME') is not None else _g('EVENTS_KEEP_DAYS'),
        "dashboard": {"host": host, "port": port, "password": pw,
                      "live_seconds": _g('RUNTIME').get_live_seconds() if _g('RUNTIME') is not None else _g('LIVE_SECONDS'),
                      "viewer_password": str((_g('CFG').get("dashboard") or {}).get("viewer_password") or ""),
                      "tls_cert": str((_g('CFG').get("dashboard") or {}).get("tls_cert") or ""),
                      "tls_key": str((_g('CFG').get("dashboard") or {}).get("tls_key") or "")},
        "heartbeat_hour": _g('HB_HOUR'),
        "snmp": cur_snmp,
        "email": cur_email,
        "metrics": cur_metrics,
        "webhook": cur_webhook,
        "discover": {
            "router": {"host": disc_host, "user": disc_user, "password": disc_pw, "port": disc_port},
            "auto_minutes": disc_minutes,
            "exclude_interfaces": _g('DISC').get("exclude_interfaces") or [],
            "only_interfaces": _g('DISC').get("only_interfaces") or [],
            "port_map": _g('DISC').get("port_map") or {},
            "new_group": _g('DISC').get("new_group") or "مكتشف",
            "max_new_per_run": _as_int(_g('DISC').get("max_new_per_run", 400), 400, 1),
        },
        "scan": {"subnets": subnets, "auto_minutes": _as_float(_g('SCAN').get("auto_minutes", 0), 0)},
    }

    b1, b2 = _g('_backup')(_g('CONFIG_PATH')), _g('_backup')(_g('DEVICES_PATH'))
    tmp = _g('CONFIG_PATH') + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as f:
        f.write(_g('render_config')(new_cfg))
    os.replace(tmp, _g('CONFIG_PATH'))

    fields = []
    for r in rows:
        for k in r:
            if k not in fields:
                fields.append(k)
    for need in existing_fields:
        if need not in fields:
            fields.append(need)
    with _g('CSV_LOCK'):
        _g('_write_csv_rows')(rows, fields)

    print("\nتم الحفظ بنجاح:")
    print(f"  {_g('CONFIG_PATH')}")
    print(f"  {_g('DEVICES_PATH')} ({len(rows)} جهاز)")
    for b in (b1, b2):
        if b:
            print(f"  نسخة احتياطية: {b}")
    print("\nشغّل الآن:  python nabd.py")
    print("ثم افتح اللوحة وأضف/عدّل الأجهزة من زر «＋ إضافة جهاز».")


# ---------------------------------------------------------------- الأوامر
def cmd_chat_id():
    if not _g('TOKEN_OK'):
        print("ضع توكن البوت في config.yaml أو في المتغير NABD_TELEGRAM_TOKEN أولاً")
        return
    print("أرسل أي رسالة للبوت (أو في المجموعة بعد إضافته) ثم شغّل هذا الأمر.")
    try:
        r = requests.get(f"https://api.telegram.org/bot{_g('TOKEN')}/getUpdates", timeout=20).json()
    except Exception as e:
        print(f"تعذر الاتصال بتيليجرام: {e}")
        return
    seen = {}
    for u in r.get("result", []):
        m = u.get("message") or u.get("channel_post") or u.get("my_chat_member") or {}
        c = m.get("chat")
        if c:
            seen[c["id"]] = c.get("title") or c.get("username") or c.get("first_name") or ""
    if not seen:
        print("لم أجد رسائل. أرسل رسالة للبوت وأعد المحاولة.")
    for cid, title in seen.items():
        print(f"chat_id: {cid}   ({title})")


def cmd_test():
    tg_on = _g('RUNTIME').get_tg_on() if _g('RUNTIME') is not None else _g('TG_ON')
    chats = _g('RUNTIME').chats if _g('RUNTIME') is not None else _g('CHATS')
    if not tg_on:
        print("أكمل token و chat_ids في config.yaml (أو استخدم NABD_TELEGRAM_TOKEN)")
        return
    for c in chats:
        result = _g('tg_send')(c, f"💓 نبض: رسالة تجريبية ناجحة\nالوقت: {_g('now_str')()}")
        if result == "ok":
            print(c, "تم")
        elif result == "drop":
            print(c, "فشل: المحادثة غير صالحة أو البوت محظور")
        else:
            print(c, "فشل: تعذر الاتصال بتيليجرام")


def cmd_check():
    print(f"نبض {_g('VERSION')} — فحص الإعدادات")
    print(f"  المجلد: {_g('BASE')}")
    print(f"  config.yaml: {'موجود' if os.path.exists(_g('CONFIG_PATH')) else 'مفقود'}")
    devs = _g('load_devices')()
    interval = _g('RUNTIME').get_interval() if _g('RUNTIME') is not None else _g('INTERVAL')
    thresh = _g('RUNTIME').get_thresh() if _g('RUNTIME') is not None else _g('THRESH')
    workers = _g('RUNTIME').get_workers() if _g('RUNTIME') is not None else _g('WORKERS')
    probe_timeout = _g('RUNTIME').get_probe_timeout() if _g('RUNTIME') is not None else _g('PROBE_TIMEOUT')
    metrics_keep_days = _g('RUNTIME').get_metrics_keep_days() if _g('RUNTIME') is not None else _g('METRICS_KEEP_DAYS')
    events_keep_days = _g('RUNTIME').get_events_keep_days() if _g('RUNTIME') is not None else _g('EVENTS_KEEP_DAYS')
    print(f"  devices.csv: {len(devs)} جهاز")
    print(f"  فترة الفحص: {interval} ثانية | حد الفشل: {thresh} | العمال: {workers}")
    print(f"  مهلة الفحص: {probe_timeout} ثانية | تفاصيل القياسات: {metrics_keep_days} يوم")
    print(f"  الاحتفاظ بالأحداث: {events_keep_days} يوم")
    tg_on = _g('RUNTIME').get_tg_on() if _g('RUNTIME') is not None else _g('TG_ON')
    chats = _g('RUNTIME').chats if _g('RUNTIME') is not None else _g('CHATS')
    snmp_on = _g('RUNTIME').get_snmp_on() if _g('RUNTIME') is not None else _g('SNMP_ON')
    disc_on = _g('RUNTIME').get_disc_on() if _g('RUNTIME') is not None else _g('DISC_ON')
    dash_pw_set = bool(_g('RUNTIME').get_dash_pw() if _g('RUNTIME') is not None else _g('DASH_PW'))
    print(f"  تيليجرام: {'مفعّل (' + str(len(chats)) + ' محادثة)' if tg_on else 'غير مفعّل'}")
    print(f"  كلمة مرور اللوحة: {'مفعّلة' if dash_pw_set else 'غير مفعّلة (تحذير)'}")
    print(f"  الاكتشاف من الراوتر: {'مفعّل' if disc_on else 'غير مفعّل'}")
    print(f"  SNMP: {'مفعّل' if snmp_on else 'غير مفعّل'} | المجتمع: {_g('SNMP').get('community', 'public')} | "
          f"كل {_g('SNMP').get('poll_seconds', 60)} ثانية")
    print(f"  البريد: {'مفعّل' if _g('email_ready')() else 'غير مفعّل'}")
    snmp_devs = [d for d in devs.values() if (d.get("snmp") or "auto").lower() != "off"]
    if snmp_devs:
        print(f"  أجهزة ستُستعلم عبر SNMP: {len(snmp_devs)}")
    local = _g('local_subnets')()
    print(f"  شبكات هذا السيرفر: {', '.join(n + '.0/24' for n in local) or 'غير معروفة'}")
    outside = [d for d in devs.values()
               if local and ".".join(d["ip"].split(".")[:3]) not in local]
    if outside:
        print(f"  تحذير: {len(outside)} جهاز خارج شبكات هذا السيرفر — شغّل نبض داخل الشبكة المراقبة.")
    missing = sorted({d["parent"] for d in devs.values()
                      if d["parent"] and d["parent"] not in devs})
    if missing:
        print("  تحذير: جهاز يتبع جهازاً غير موجود: " + "، ".join(missing))
    by_ip = {}
    for d in devs.values():
        by_ip.setdefault(d["ip"], []).append(d["name"])
    dupes = [names for names in by_ip.values() if len(names) > 1]
    for names in dupes:
        print("  تحذير: عنوان مكرر: " + "، ".join(names))
    try:
        _g('init_db')()
        _g('db_exec')("SELECT 1")
        print("  قاعدة البيانات: تعمل")
    except Exception as e:
        print(f"  قاعدة البيانات: خطأ — {e}")
    checks = (("الراوتر", next((d["ip"] for d in devs.values() if d["kind"] == "router"), None)),
              ("الإنترنت", next((d["ip"] for d in devs.values() if d["kind"] == "internet"), None)))
    checks = [(label, ip) for label, ip in checks if ip]
    if checks:
        results = _g('ProbeScheduler')(_g('PingProbe')(timeout=_g('PROBE_TIMEOUT')),
                                 timeout=_g('PROBE_TIMEOUT')).run(_g('as_targets')(checks))
        for (label, ip), (_name, result) in zip(checks, results, strict=False):
            print(f"  فحص {label} ({ip}): " +
                  (f"يعمل ({result.latency_ms:.0f} ms)" if result.ok
                   else f"لا يستجيب ({result.error or 'فشل'} )"))
    print(f"  عناوين هذا السيرفر: {', '.join(_g('lan_ips')()) or 'غير معروفة'}")
    print("إذا كانت أجهزة الشبكة لا تستجيب بينما الراوتر يعمل، تأكد أن نبض يعمل على جهاز داخل نفس الشبكة.")


def cmd_db_health():
    """تقرير صحة قاعدة البيانات من سطر الأوامر: python nabd.py --db-health"""
    h = _g('DBM').health_report()
    state = {"good": "ممتازة", "warning": "تحتاج انتباهاً",
             "critical": "حرجة"}.get(h["state"], h["state"])
    pool = h["pool"] or {}
    wd = h["watchdog"] or {}
    bk = h["backups"] or {}
    print("🩺 تقرير صحة قاعدة بيانات نبض")
    print("  الحالة: " + state)
    print("  المحرك: " + ("PostgreSQL" if h["driver"] == "postgres" else "SQLite"))
    print("  الاتصال: " + ("متصل" if h["connected"] else "غير متصل — " + h["error"]))
    print("  زمن الاستجابة: " + ("—" if h["latency_ms"] is None
                                  else str(h["latency_ms"]) + " مللي ثانية"))
    print("  الإصدار: " + (h["version"] or "—"))
    print("  المسار: " + (h["path"] or "—"))
    print("  الحجم: " + str(h["size_bytes"]) + " بايت")
    print("  التجمع: خامل " + str(pool.get("idle", 0)) + " / " + str(pool.get("max", 0)) +
          " · أُنشئ " + str(pool.get("created", 0)) +
          " · أُعيد استخدام " + str(pool.get("reused", 0)))
    print("  المراقبة: " + ("مفعّلة · إعادة تشغيل " + str(wd.get("restarts", 0))
                            if wd.get("enabled") else "متوقفة"))
    print("  النسخ: " + str(bk.get("count", 0)) + " · أحدثها قبل " +
          ("—" if bk.get("age_hours") is None else str(bk["age_hours"]) + " ساعة"))
    if h["postgres"]:
        print("  PostgreSQL: " + ", ".join(f"{k}={v}" for k, v in h["postgres"].items()))
    if h["recommendations"]:
        print("  التوصيات:")
        for r in h["recommendations"]:
            print("   • " + r)
    else:
        print("  التوصيات: لا توجد ملاحظات — كل شيء يعمل بشكل طبيعي.")
    return 0 if h["ok"] else 1
