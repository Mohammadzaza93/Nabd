# -*- coding: utf-8 -*-
"""Metrics/SLA/reporting helpers extracted from nabd.py."""

from __future__ import annotations

import time


def record_samples(force=False, *, metrics_on, last_sample, metrics_step, lock, devs, runtime, sample_store, log):
    """يحفظ نقطة قياس لكل جهاز في SQLite (ping + SNMP) كل METRICS_STEP ثانية."""
    if not metrics_on:
        return 0, last_sample
    now = time.time()
    if not force and now - last_sample < metrics_step:
        return 0, last_sample
    last_sample = now
    with lock:
        dev_list = [dict(d) for d in devs.values()]
    with runtime.snmp_lock:
        states = {n: dict(s) for n, s in runtime.snmp_state.items() if s.get("ok")}
    rows = []
    for d in dev_list:
        st = states.get(d["name"]) or {}
        sm = st.get("summary") or {}
        up = d.get("raw") == "up"
        rows.append((
            now, d["name"], d.get("rtt") if up else None,
            sm.get("cpu"), sm.get("mem_pct"), sm.get("in_bps"), sm.get("out_bps"),
            sm.get("ports_up"), sm.get("ports"),
        ))
    if not rows:
        return 0, last_sample
    try:
        return (sample_store.append_rows(rows) or len(rows)), last_sample
    except Exception as e:
        log(f"تعذر حفظ القياسات: {e}")
        return 0, last_sample


SAMPLE_RANGES = {"1h": 3600, "6h": 21600, "24h": 86400,
                 "7d": 604800, "30d": 2592000, "90d": 7776000}

# تفاصيل حديثة + متوسطات ساعية قديمة في استعلام واحد شفاف للمحركين.
# كل صف يمثّل n عيّنة، منها up_n ناجحة وknown_n معروفة النتيجة:
# - الصف الخام: عيّنة واحدة معروفة.
# - الصف الساعي الجديد: n=samples وup_n=up_samples.
# - الصف الساعي القديم (up_samples IS NULL): عدد عيّناته معروف لكن نتيجة
#   كل عيّنة مجهولة، فلا يدخل في نسبة التوفر (known_n=0) ويظهر في
#   legacy_unknown_samples بدل اختراع دقة غير موجودة.
SAMPLE_SOURCE = (
    "(SELECT ts, name, rtt, cpu, mem, in_bps, out_bps, ports_up, ports_total, "
    " 1 AS n, CASE WHEN rtt IS NOT NULL THEN 1 ELSE 0 END AS up_n, 1 AS known_n "
    " FROM samples WHERE ts >= ? "
    " UNION ALL "
    " SELECT ts, name, rtt, cpu, mem, in_bps, out_bps, ports_up, ports_total, "
    " COALESCE(samples, 1) AS n, up_samples AS up_n, "
    " CASE WHEN up_samples IS NULL THEN 0 ELSE COALESCE(samples, 1) END AS known_n "
    " FROM sample_hourly WHERE ts >= ? AND ts < ?)"
)


def metrics_series(name, range_key="24h", max_points=240, *, db_exec, sample_ranges=SAMPLE_RANGES, sample_source=SAMPLE_SOURCE, metrics_keep_days, metrics_step):
    seconds = sample_ranges.get(range_key)
    if not seconds:
        return None
    now = time.time()
    since = now - seconds
    raw_cutoff = now - metrics_keep_days * 86400
    step = max(metrics_step, int(seconds / max_points))
    rows = db_exec(
        f"""SELECT CAST(s.ts/? AS INTEGER)*?,
                  SUM(s.rtt * s.up_n) / NULLIF(SUM(CASE WHEN s.rtt IS NOT NULL THEN s.up_n END), 0),
                  SUM(s.cpu * s.n) / NULLIF(SUM(CASE WHEN s.cpu IS NOT NULL THEN s.n END), 0),
                  SUM(s.mem * s.n) / NULLIF(SUM(CASE WHEN s.mem IS NOT NULL THEN s.n END), 0),
                  SUM(s.in_bps * s.n) / NULLIF(SUM(CASE WHEN s.in_bps IS NOT NULL THEN s.n END), 0),
                  SUM(s.out_bps * s.n) / NULLIF(SUM(CASE WHEN s.out_bps IS NOT NULL THEN s.n END), 0),
                  SUM(s.up_n), SUM(s.known_n), SUM(s.n)
           FROM {sample_source} s WHERE s.name=? GROUP BY 1 ORDER BY 1""",
        (step, step, since, since, raw_cutoff, name))
    series = []
    for r in rows:
        series.append([int(r[0]),
                       None if r[1] is None else round(r[1], 2),
                       None if r[2] is None else round(r[2], 1),
                       None if r[3] is None else round(r[3], 1),
                       None if r[4] is None else round(r[4], 1),
                       None if r[5] is None else round(r[5], 1),
                       int(r[6] or 0), int(r[7] or 0)])
    total = sum(p[7] for p in series)
    represented = sum(int(r[8] or 0) for r in rows)
    up = sum(p[6] for p in series)
    pcts = [p[2] for p in series if p[2] is not None]
    mems = [p[3] for p in series if p[3] is not None]
    summary = {
        "samples": total,
        "up": up,
        "pct": round(up * 100.0 / total, 2) if total else None,
        "coverage_pct": round(min(100.0, represented * metrics_step * 100.0 / seconds), 2) if seconds else None,
        "avg_cpu": round(sum(pcts) / len(pcts), 1) if pcts else None,
        "avg_mem": round(sum(mems) / len(mems), 1) if mems else None,
        "peak_in": max([p[4] for p in series if p[4] is not None] or [0]),
        "peak_out": max([p[5] for p in series if p[5] is not None] or [0]),
    }
    return {"name": name, "range": range_key, "since": since, "until": now,
            "step": step, "series": series, "summary": summary}


def sla_report(range_key="24h", *, db_exec, sample_ranges=SAMPLE_RANGES, sample_source=SAMPLE_SOURCE, metrics_keep_days, metrics_step, lock, devs, maintenance_seconds):
    seconds = sample_ranges.get(range_key)
    if not seconds:
        return None
    now = time.time()
    since = now - seconds
    raw_cutoff = now - metrics_keep_days * 86400
    stats = {}
    for r in db_exec(
            f"""SELECT s.name, SUM(s.known_n),
                      SUM(s.up_n),
                      SUM(s.rtt * s.up_n) / NULLIF(SUM(CASE WHEN s.rtt IS NOT NULL THEN s.up_n END), 0),
                      SUM(s.cpu * s.n) / NULLIF(SUM(CASE WHEN s.cpu IS NOT NULL THEN s.n END), 0),
                      SUM(s.mem * s.n) / NULLIF(SUM(CASE WHEN s.mem IS NOT NULL THEN s.n END), 0),
                      MAX(s.in_bps), MAX(s.out_bps),
                      MIN(s.ts), MAX(s.ts), SUM(s.n), SUM(s.n - s.known_n)
               FROM {sample_source} s
               WHERE NOT EXISTS (
                   SELECT 1 FROM maintenance_log m
                   WHERE m.name=s.name AND s.ts BETWEEN m.started AND m.ended)
               GROUP BY s.name""", (since, since, raw_cutoff)):
        stats[r[0]] = {
            # samples = عيّنات معروفة النتيجة فقط (أساس نسبة التوفر)
            "samples": int(r[1] or 0), "up_samples": int(r[2] or 0),
            "avg_rtt": None if r[3] is None else round(r[3], 1),
            "avg_cpu": None if r[4] is None else round(r[4], 1),
            "avg_mem": None if r[5] is None else round(r[5], 1),
            "peak_in": r[6] or 0, "peak_out": r[7] or 0,
            "first": r[8], "last": r[9],
            "represented_samples": int(r[10] or 0),
            "legacy_unknown_samples": int(r[11] or 0),
        }
    outages = {}
    for r in db_exec(
            f"""SELECT name, SUM(CASE WHEN up=0 AND prev=1 THEN 1 ELSE 0 END)
               FROM (SELECT s.name, s.ts,
                            CASE WHEN s.known_n > 0 AND s.up_n >= s.known_n THEN 1
                                 WHEN s.known_n > 0 THEN 0 END up,
                            LAG(CASE WHEN s.known_n > 0 AND s.up_n >= s.known_n THEN 1
                                     WHEN s.known_n > 0 THEN 0 END)
                              OVER (PARTITION BY s.name ORDER BY s.ts) prev
                     FROM {sample_source} s
                     WHERE NOT EXISTS (
                         SELECT 1 FROM maintenance_log m
                         WHERE m.name=s.name AND s.ts BETWEEN m.started AND m.ended))
                     AS outage_rows
               WHERE prev=1 AND up=0 GROUP BY name""", (since, since, raw_cutoff)):
        outages[r[0]] = int(r[1] or 0)
    days = {}
    for r in db_exec(
            f"""SELECT s.name, CAST((? - s.ts)/86400 AS INTEGER) d, SUM(s.known_n),
                      SUM(s.up_n)
               FROM {sample_source} s
               WHERE NOT EXISTS (
                   SELECT 1 FROM maintenance_log m
                   WHERE m.name=s.name AND s.ts BETWEEN m.started AND m.ended)
               GROUP BY s.name, d""", (now, since, since, raw_cutoff)):
        if r[2]:
            days.setdefault(r[0], {})[int(r[1])] = (r[3] or 0) * 100.0 / r[2]
    with lock:
        dev_list = [dict(d) for d in devs.values()]
    out = []
    total_samples = total_up = 0
    total_represented = 0
    total_legacy_unknown = 0
    for d in dev_list:
        st = stats.get(d["name"])
        maint = round(maintenance_seconds(d["name"], since, now), 1)
        represented = st["represented_samples"] if st else 0
        legacy_unknown = st["legacy_unknown_samples"] if st else 0
        total_represented += represented
        total_legacy_unknown += legacy_unknown
        # التغطية: كم من نافذة التقرير (بعد استبعاد الصيانة) تمثّله عيّنات فعلية.
        window = max(1.0, seconds - maint)
        coverage = round(min(100.0, represented * metrics_step * 100.0 / window), 2)
        if not st or not st["samples"]:
            out.append({"name": d["name"], "ip": d["ip"], "kind": d["kind"],
                        "group": d["group"], "eff": d["eff"], "samples": 0,
                        "pct": None, "avg_rtt": None, "outages": 0,
                        "downtime": 0, "mttr": None, "avg_cpu": None,
                        "avg_mem": None, "peak_in": 0, "peak_out": 0,
                        "maintenance": maint, "days": [],
                        "coverage_pct": coverage,
                        "legacy_unknown_samples": legacy_unknown})
            continue
        pct = st["up_samples"] * 100.0 / st["samples"]
        # زمن التوقف من مدة العيّنات المعروفة فعلاً، لا من أول/آخر عيّنة
        # (غياب العيّنات لا يُحتسب توفراً ولا توقفاً، ويظهر في التغطية).
        span = min(window, st["samples"] * metrics_step)
        down = span * (1 - pct / 100.0)
        oc = outages.get(d["name"], 0)
        total_samples += st["samples"]
        total_up += st["up_samples"]
        mtbf = round((span - down) / oc, 0) if oc else (round(span, 0) if span > 0 else None)
        out.append({
            "name": d["name"], "ip": d["ip"], "kind": d["kind"], "group": d["group"],
            "eff": d["eff"], "samples": st["samples"], "pct": round(pct, 2),
            "avg_rtt": st["avg_rtt"], "outages": oc,
            "downtime": round(down, 0),
            "mttr": round(down / oc, 0) if oc else None,
            "mtbf": mtbf,
            "avg_cpu": st["avg_cpu"], "avg_mem": st["avg_mem"],
            "peak_in": st["peak_in"], "peak_out": st["peak_out"],
            "maintenance": maint,
            "coverage_pct": coverage,
            "legacy_unknown_samples": legacy_unknown,
            "days": [{"d": k, "pct": round(v, 1)}
                     for k, v in sorted(days.get(d["name"], {}).items()) if k < 90],
        })
    out.sort(key=lambda x: (x["pct"] if x["pct"] is not None else 101, x["name"]))
    monitored = [x for x in out if x["samples"]]
    top_down = sorted([x for x in monitored if x["outages"] or x["downtime"]],
                      key=lambda x: (-x["outages"], -x["downtime"], x["name"]))[:10]
    total_downtime = round(sum(x["downtime"] for x in out), 0)
    total_outages = sum(x["outages"] for x in out)
    return {
        "range": range_key, "since": since, "until": now,
        "summary": {
            "devices": len(out),
            "monitored": len(monitored),
            "pct": round(total_up * 100.0 / total_samples, 2) if total_samples else None,
            "coverage_pct": (round(min(100.0, total_represented * metrics_step * 100.0
                                        / max(1.0, seconds * max(1, len(out))
                                              - sum(x["maintenance"] for x in out))), 2)
                             if out else None),
            "legacy_unknown_samples": total_legacy_unknown,
            "outages": total_outages,
            "downtime": total_downtime,
            "mttr": round(total_downtime / total_outages, 0) if total_outages else None,
            "mtbf": (round(sum((x["mtbf"] or 0) for x in monitored if x["mtbf"]) / max(1, sum(1 for x in monitored if x["mtbf"])), 0)
                    if any(x["mtbf"] for x in monitored) else None),
            "maintenance": round(sum(x["maintenance"] for x in out), 1),
        },
        "top_down": [{"name": x["name"], "ip": x["ip"], "group": x["group"],
                      "outages": x["outages"], "downtime": x["downtime"],
                      "mttr": x["mttr"], "mtbf": x["mtbf"], "pct": x["pct"]}
                     for x in top_down],
        "devices": out,
    }


# ---------------------------------------------------------------- الصيانة والتنبيهات
def smart_summary(range_key="24h", *, db_exec, sample_ranges=SAMPLE_RANGES, sla_report_fn):
    """ملخص ذكي: أجهزة متذبذبة، أسوأ زمن استجابة، تغيّرات جديدة، وأسوأ توفر."""
    seconds = sample_ranges.get(range_key) or 86400
    since = time.time() - seconds
    rep = sla_report_fn(range_key) or {}
    devs = [d for d in (rep.get("devices") or []) if d.get("samples")]
    flapping = sorted([d for d in devs if (d.get("outages") or 0) >= 2],
                      key=lambda x: (-x["outages"], x["name"]))[:8]
    slowest = sorted([d for d in devs if d.get("avg_rtt") is not None],
                     key=lambda x: -x["avg_rtt"])[:5]
    worst = [d for d in devs if d.get("pct") is not None][:5]   # sla_report يرتب تصاعدياً
    try:
        incs = db_exec("SELECT name, COUNT(*), SUM(CASE WHEN ended IS NULL THEN 1 ELSE 0 END) "
                       "FROM incidents WHERE started>=? GROUP BY name "
                       "ORDER BY COUNT(*) DESC LIMIT 8", (since,))
    except Exception:
        incs = []
    try:
        new_clients = int((db_exec("SELECT COUNT(*) FROM wifi_clients WHERE first_seen>=?",
                                   (since,)) or [[0]])[0][0] or 0)
    except Exception:
        new_clients = 0
    try:
        new_devices = int((db_exec("SELECT COUNT(*) FROM events WHERE ts>=? AND etype='new_device'",
                                   (since,)) or [[0]])[0][0] or 0)
    except Exception:
        new_devices = 0
    summary = rep.get("summary") or {}
    return {
        "range": range_key, "since": since, "at": time.time(),
        "pct": summary.get("pct"), "outages": summary.get("outages", 0),
        "downtime": summary.get("downtime", 0), "mttr": summary.get("mttr"),
        "monitored": summary.get("monitored", 0),
        "flapping": [{"name": d["name"], "outages": d["outages"], "pct": d["pct"]}
                     for d in flapping],
        "slowest": [{"name": d["name"], "avg_rtt": d["avg_rtt"],
                     "group": d["group"], "pct": d["pct"]} for d in slowest],
        "worst": [{"name": d["name"], "pct": d["pct"], "group": d["group"]}
                  for d in worst],
        "incidents": [{"name": r[0], "count": int(r[1] or 0),
                       "open": int(r[2] or 0)} for r in incs],
        "new_clients": new_clients, "new_devices": new_devices,
    }


def smart_summary_text(range_key="24h", *, smart_summary_fn, sample_ranges=SAMPLE_RANGES, fmt_dur):
    """نص قصير للملخص يصلح للتنبيهات اليومية/الأسبوعية."""
    s = smart_summary_fn(range_key)
    label = sample_ranges and {"24h": "24 ساعة", "7d": "7 أيام"}.get(range_key, range_key)
    out = [f"📊 ملخص {label}: التوفر " +
           ("—" if s["pct"] is None else f"{s['pct']}%") +
           f" · انقطاعات {s['outages']} · توقف {fmt_dur(s['downtime'])}"]
    if s["flapping"]:
        out.append("🔁 متذبذب: " + "، ".join(
            f"{x['name']} ({x['outages']})" for x in s["flapping"][:5]))
    if s["slowest"]:
        out.append("🐢 أبطأ استجابة: " + "، ".join(
            f"{x['name']} ({round(x['avg_rtt'])}ms)" for x in s["slowest"][:3]))
    if s["worst"]:
        out.append("📉 أسوأ توفر: " + "، ".join(
            f"{x['name']} ({x['pct']}%)" for x in s["worst"][:3]))
    if s["new_devices"] or s["new_clients"]:
        out.append(f"🆕 جديد: {s['new_devices']} جهاز · {s['new_clients']} متصل واي فاي")
    return "\n".join(out)
