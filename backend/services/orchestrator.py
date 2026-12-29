# -*- coding: utf-8 -*-
"""Orchestration (cycle/monitor loop) extracted from nabd.py."""

from __future__ import annotations

import threading as _threading
import time
from datetime import date, datetime


def send_group(items, icon, title, tail_fn, kind=None, *, now_str, notify):
    if not items:
        return
    stamp = now_str()
    if len(items) <= 5:
        for d in items:
            notify(
                f"{icon} {title}: {d['name']} ({d['ip']})\n"
                f"النوع: {d['kind']} | المجموعة: {d['group']}\n"
                f"{tail_fn(d)}الوقت: {stamp}",
                kind,
            )
        return
    groups = {}
    for d in items:
        groups[d["group"]] = groups.get(d["group"], 0) + 1
    lines = "\n".join(f"• {g}: {n}" for g, n in sorted(groups.items(), key=lambda x: -x[1]))
    names = "، ".join(d["name"] for d in items[:12]) + (" ..." if len(items) > 12 else "")
    notify(f"{icon} {title} ({len(items)} جهاز دفعة واحدة)\n{lines}\n{names}\nالوقت: {stamp}", kind)

def cycle(*, lock, devs, as_targets, ProbeScheduler, PingProbe, probe_timeout, workers,
          publisher, ping_tracker_get, threshold, chain_has_down, log_event, open_incident,
          update_incident, close_incidents, affected_by, maintenance_map, net, now_str,
          fmt_dur, notify, diagnose_down, poll_recovered, snmp_on_get, send_group_fn,
          threading_mod=None):
    LOCK = lock
    DEVS = devs
    PROBE_TIMEOUT = probe_timeout
    WORKERS = workers
    COLLECTOR_PUBLISHER = publisher
    PING_TRACKER = ping_tracker_get() if callable(ping_tracker_get) else ping_tracker_get
    THRESH = threshold
    NET = net
    SNMP_ON = snmp_on_get() if callable(snmp_on_get) else snmp_on_get
    with LOCK:
        names = list(DEVS)

    # Collector مستقل: فحص متوازٍ بمهلة صارمة، ثم نشر النتائج قبل أي قرار تنبيه.
    targets = as_targets([(name, DEVS[name]["ip"]) for name in names])
    scheduler = ProbeScheduler(PingProbe(timeout=PROBE_TIMEOUT),
                               max_workers=WORKERS, timeout=PROBE_TIMEOUT)
    raw_results = scheduler.run(targets)
    # worker الـ publisher يعالج النتائج في خيط مستقل، فلا ينتظر الفحص
    # اكتمال التخزين أو التنبيهات أو webhook.
    COLLECTOR_PUBLISHER.publish_many(raw_results)
    results = [(name, result.ok, result.latency_ms) for name, result in raw_results]
    transitions = {}
    for name, result in raw_results:
        if PING_TRACKER is not None:
            transitions[name] = PING_TRACKER.record(name, result.ok)

    now = time.time()
    downs, ups = [], []
    deps, down_dur = {}, {}
    net_msg = None
    maint = maintenance_map()

    with LOCK:
        for name, ok, rtt in results:
            d = DEVS[name]
            transition = transitions.get(name)
            if ok and not (transition and transition.state == "down"):
                d["fails"] = 0
                d["rtt"] = rtt
                d["raw"] = "up"
                d["last_ok"] = now
            elif ok:
                # نجاح أول بعد سقوط: عودة معلّقة، لا نقلب الحالة بعد.
                d["fails"] = transition.consecutive_failures
                d["rtt"] = rtt
                d["last_ok"] = now
            else:
                d["fails"] = (transition.consecutive_failures if transition
                              else d["fails"] + 1)
                should_down = (transition.state == "down" if transition
                               else d["fails"] >= THRESH)
                if should_down and d["raw"] != "down":
                    d["raw"] = "down"
                    # وقت أول فشل في السلسلة، لا وقت إعلان السقوط.
                    d["down_at"] = (transition.down_at if transition
                                    and transition.down_at else now)
                    d["rtt"] = None

        for d in DEVS.values():
            old = d["eff"]
            if d["raw"] == "up":
                new = "up"
            elif d["raw"] == "down":
                new = "unreachable" if chain_has_down(d) else "down"
            else:
                new = "unknown"
            if new == d["eff"]:
                continue
            silent_maint = d["name"] in maint
            d["eff"] = new
            d["since"] = now
            transition = transitions.get(d["name"])
            restored_down = (new == "down" and old == "unknown" and transition
                             and transition.state == "down"
                             and not transition.just_failed)
            if new == "down":
                if d["kind"] != "internet":
                    if restored_down:
                        # سقوط مستمر من قبل إعادة التشغيل: لا تنبيه مكرر.
                        d["alerted"] = True
                        d["since"] = d.get("down_at") or now
                    elif silent_maint:
                        # كتم الزوج: لا alerted حتى لا تولد عودة يتيمة.
                        d["down_suppressed"] = True
                    elif not d["alerted"]:
                        d["alerted"] = True
                        d["down_suppressed"] = False
                        downs.append(d)
                if not restored_down:
                    log_event(now, d["name"], d["ip"], "down")
            elif new == "unreachable":
                log_event(now, d["name"], d["ip"], "unreachable")
            elif new == "up":
                d["down_suppressed"] = False
                if d["alerted"]:
                    if silent_maint:
                        d["up_pending"] = True  # تُرسل بعد انتهاء الصيانة
                    else:
                        d["alerted"] = False
                        d["up_pending"] = False
                        ups.append(d)
                if old != "unknown":
                    log_event(now, d["name"], d["ip"], "up")

        # تعويض الصيانة: سقوط استمر بعد انتهائها يُعلن، وعودة مكتمة تُرسل.
        for d in DEVS.values():
            if d["name"] in maint or d["kind"] == "internet":
                continue
            transition = transitions.get(d["name"])
            recovering = bool(transition and transition.consecutive_successes)
            if (d["eff"] == "down" and d.get("down_suppressed")
                    and not d["alerted"] and not recovering):
                d["alerted"] = True
                d["down_suppressed"] = False
                downs.append(d)
            elif d["eff"] == "up" and d.get("up_pending") and d["alerted"]:
                d["alerted"] = False
                d["up_pending"] = False
                ups.append(d)

        # الانقطاعات: تُفتح عند السقوط وتُغلق عند العودة (حتى بعد إعادة تشغيل نبض)
        to_diagnose, recovered = [], []
        for d in DEVS.values():
            if d["eff"] in ("down", "unreachable") and d["since"] == now:
                uid = open_incident(d["name"], d["ip"], "device", d.get("down_at") or now,
                                    "قيد التشخيص", {"state": d["eff"]})
                if uid:
                    update_incident(uid, state=d["eff"])
                    announce = d["eff"] == "down" and d["name"] not in maint
                    to_diagnose.append((uid, d["name"], announce))
            elif d["eff"] == "up" and d["since"] == now:
                close_incidents(d["name"], now, "device")
                recovered.append(d["name"])

        deps = {d["name"]: affected_by(d["name"]) for d in downs}
        down_dur = {d["name"]: now - (d["down_at"] or d["since"]) for d in ups}

        # حالة الإنترنت: نعتمد على الفحص المباشر لخوادم الإنترنت.
        # هذا يتعامل أيضاً مع انقطاع الإنترنت الذي يكون سببه الراوتر نفسه.
        nets = [d for d in DEVS.values() if d["kind"] == "internet"]
        NET["probes"] = len(nets)
        NET["probes_up"] = sum(1 for d in nets if d["raw"] == "up")
        if nets:
            if NET["probes_up"] > 0:
                ns = "up"
            elif all(d["raw"] == "down" for d in nets):
                ns = "down"
            else:
                ns = NET["state"]
            if ns != NET["state"]:
                isp = next((d for d in DEVS.values() if d["kind"] == "isp"), None)
                isp_txt = ""
                if isp:
                    isp_txt = "\nبوابة المزود: " + ("متاحة" if isp["raw"] == "up" else "لا تستجيب") + "\n"
                if ns == "down":
                    NET["down_at"] = now
                    net_msg = f"🌐❌ انقطع الإنترنت{isp_txt}\nالوقت: {now_str()}"
                    log_event(now, "الإنترنت", "-", "down")
                elif NET["state"] == "down":
                    dur = fmt_dur(now - (NET["down_at"] or now))
                    net_msg = f"🌐✅ عاد الإنترنت\nمدة الانقطاع: {dur}\nالوقت: {now_str()}"
                    log_event(now, "الإنترنت", "-", "up")
                NET["state"] = ns
                NET["since"] = now
        NET["ready"] = True

    def down_tail(d):
        n = deps.get(d["name"], 0)
        return f"⚠️ سبب جذري محتمل: انقطاعه عزل {n} جهاز تابع (تم كتم تنبيهاتها).\n" if n else ""

    send_group_fn(downs, "🔴", "انقطاع", down_tail, "device_down")
    send_group_fn(ups, "🟢", "رجع", lambda d: f"مدة الانقطاع: {fmt_dur(down_dur.get(d['name'], 0))}\n", "device_up")
    if net_msg:
        notify(net_msg, "internet")
    th = (threading_mod or _threading)
    if to_diagnose:
        th.Thread(target=diagnose_down, args=(to_diagnose,), daemon=True).start()
    if recovered and SNMP_ON:
        th.Thread(target=poll_recovered, args=(recovered,), daemon=True).start()

def monitor_loop(*, apply_maintenance_schedules, cycle_fn, bump_status, record_samples,
                 prune_events, prune_samples, dbm, log, hb_hour_get, lock, devs,
                 smart_summary_text, fmt_dur, notify, last_cycle, interval_get,
                 security_check=None):
    DBM = dbm
    LOCK = lock
    DEVS = devs
    LAST_CYCLE = last_cycle
    last_hb = None
    last_prune = None
    last_ext_sync = 0.0
    last_security = 0.0
    while True:
        started = time.time()
        try:
            apply_maintenance_schedules()
        except Exception as e:
            log(f"خطأ في الصيانة المجدولة: {e}")
        try:
            cycle_fn()
            bump_status()
        except Exception as e:
            log(f"خطأ في دورة الفحص: {e}")
        if security_check and (time.time() - last_security >= 60):
            last_security = time.time()
            try:
                security_check()
            except Exception as e:
                log(f"خطأ في الفحص الأمني: {e}")
        LAST_CYCLE["at"] = time.time()
        LAST_CYCLE["duration"] = round(LAST_CYCLE["at"] - started, 2)
        try:
            record_samples()
        except Exception as e:
            log(f"خطأ في حفظ القياسات: {e}")
        try:
            today = date.today()
            if last_prune != today:
                prune_events()
                prune_samples()
                last_prune = today
            try:
                DBM.maybe_backup()
            except Exception as e:
                log(f"تعذر إنشاء نسخة احتياطية تلقائية: {e}")
            if DBM.external_dir and time.time() - last_ext_sync >= 3600:
                last_ext_sync = time.time()
                try:
                    ext = DBM.sync_external()
                    if ext.get("error"):
                        log(f"مزامنة النسخ الخارجية: {ext['error']}")
                    elif ext.get("copied"):
                        log(f"نُسخت {len(ext['copied'])} نسخة إلى المجلد الخارجي {ext.get('path')}")
                except Exception as e:
                    log(f"تعذر مزامنة النسخ الخارجية: {e}")
            now = datetime.now()
            if hb_hour_get() is not None and now.hour == hb_hour_get() and last_hb != today:
                last_hb = today
                with LOCK:
                    vals = list(DEVS.values())
                up = sum(1 for d in vals if d["eff"] == "up")
                bad = [d["name"] for d in vals if d["eff"] == "down"]
                unreachable = sum(1 for d in vals if d["eff"] == "unreachable")
                txt = f"💓 نبض يعمل بشكل طبيعي\nمتصل: {up} من {len(vals)}"
                if bad:
                    txt += f"\nمتوقف: {len(bad)} ← " + "، ".join(bad[:15])
                if unreachable:
                    txt += f"\nتعذر الوصول (بسبب جهاز أعلى): {unreachable}"
                try:
                    txt += "\n\n" + smart_summary_text("24h")
                except Exception as e:
                    log(f"تعذر بناء الملخص الذكي: {e}")
                notify(txt, "daily_report")
        except Exception as e:
            log(f"خطأ في التقرير اليومي: {e}")
        time.sleep(max(1, interval_get() - (time.time() - started)))
