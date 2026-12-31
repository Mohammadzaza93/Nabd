# -*- coding: utf-8 -*-
"""مسارات المراقبة والصحة والتقارير (observability) — انتقلت من nabd.py.

جميع التبعيات تُحقن صرياً عند register(). القيم المتغيّرة وقت التشغيل
(SNMP_ON, INTERVAL, PING_TRACKER, PAGE, ...) تُمرر كدوال GET حتى تُقرأ
القيمة الحالية عند كل طلب.
"""
from __future__ import annotations

import csv
import io
import os
import time
from datetime import datetime

from flask import Blueprint, Response, g, jsonify, request

from backend.core import auth
from backend.i18n import request_language, translate_row
from web.pages import FAVICON


def _prom_escape(value):
    return str(value).replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')

def register(app, *, db_exec, LOCK, DEVS, NET, RUNTIME, DBM, STARTED_AT,
             VERSION, LAST_CYCLE, SAMPLE_RANGES, COLLECTOR_SERVICE,
             maintenance_map, snmp_summary, snmp_candidates, alert_counts,
             active_alerts, metrics_series, sla_report, smart_summary,
             fmt_dur, collector_payload, get_interval, get_live_seconds,
             get_workers, get_snmp_on, get_dash_pw, get_ping_tracker, page,
             service_quality_get=None,
             get_publisher=None, get_basic_auth_enabled=None, get_tls_active=None,
             get_mfa_secret=None, mfa_secret_from_env=None,
             get_report_branding=None,
             maybe_send_scheduled_report=None, report_html_fn=None, write_guard=None,
             get_language=None):
    """سجّل مسارات observability ويعيد الـ Blueprint.

    التبعيات المستقرة (LOCK, DEVS, NET, ...) تُحقن بأسمائها الأصلية، والمتغيّرة
    وقت التشغيل تُمرر كدوال GET (get_snmp_on, get_interval, page, ...).
    """
    bp = Blueprint("observability", __name__)

    @bp.route("/api/status")
    def api_status():
        limit = request.args.get("limit", 40, type=int)
        if limit is None:
            limit = 40
        limit = max(1, min(200, limit))
        with LOCK:
            devs = [
                {k: d[k] for k in ("name", "ip", "kind", "group", "parent", "parent_port", "agent", "mac", "eff", "rtt",
                                   "since", "last_ok", "down_at", "ports", "ports_at",
                                   "snmp", "profile", "limits", "fails", "raw")}
                | {"has_snmp_community": bool(d.get("snmp_community"))}
                for d in DEVS.values()
            ]
            net = {k: NET[k] for k in ("state", "since", "down_at", "probes", "probes_up", "ready")}
        maint = maintenance_map()
        by_name = {d["name"]: d for d in devs}
        try:
            causes = dict(db_exec("SELECT name,cause FROM incidents WHERE kind='device' "
                                  "AND ended IS NULL"))
        except Exception:
            causes = {}
        for d in devs:
            d["maint_until"] = maint.get(d["name"], 0)
            d["snmp_info"] = snmp_summary(d["name"])
            parent = d.get("parent") or ""
            blocked_by = ""
            cur = parent
            seen = set()
            while cur and cur in by_name and cur not in seen:
                seen.add(cur)
                p = by_name[cur]
                if p.get("raw") == "down" or p.get("eff") == "down":
                    blocked_by = cur
                    break
                if p.get("eff") == "unreachable":
                    # تابع للأعلى حتى نجد السبب الأصلي
                    parent2 = p.get("parent") or ""
                    if not parent2:
                        blocked_by = cur
                        break
                cur = p.get("parent") or ""
            d["blocked_by"] = blocked_by if d["eff"] == "unreachable" else ""
            if d["eff"] == "down":
                d["reason"] = "لا يستجيب لفحص Ping"
                if d.get("fails"):
                    d["reason"] += f" (فشل متتالٍ: {d['fails']})"
                if d.get("down_at"):
                    d["down_since_seconds"] = max(0, int(time.time() - d["down_at"]))
            elif d["eff"] == "unreachable":
                d["reason"] = (f"لا يمكن الوصول — الجهاز الأعلى متوقف: {blocked_by}"
                               if blocked_by else "لا يمكن الوصول — جهاز أعلى في المسار متوقف")
            elif d["eff"] == "unknown":
                d["reason"] = "بانتظار أول فحص"
            else:
                d["reason"] = "يستجيب بشكل طبيعي"
                si = d.get("snmp_info") or {}
                if si.get("ok") and si.get("sysname"):
                    d["reason"] = f"يستجيب — SNMP: {si.get('sysname')}"
            if d["eff"] in ("down", "unreachable") and causes.get(d["name"]) not in (None, "قيد التشخيص"):
                d["reason"] = "السبب المرجّح: " + causes[d["name"]]
            d.pop("raw", None)
        snmp_list = [d["snmp_info"] for d in devs if d.get("snmp_info")]
        with RUNTIME.snmp_lock:
            snmp_poll = dict(RUNTIME.snmp_poll_state)
        snmp_block = {
            "enabled": bool(get_snmp_on()),
            "monitored": len(snmp_candidates()),
            "responded": sum(1 for s in snmp_list if s.get("ok")),
            "poll": snmp_poll,
        }
        counts = {"total": len(devs), "up": 0, "down": 0, "unreachable": 0, "unknown": 0}
        for d in devs:
            counts[d["eff"]] = counts.get(d["eff"], 0) + 1
        events_unavailable = False
        try:
            rows = db_exec(
                "SELECT ts,name,ip,etype FROM events ORDER BY ts DESC LIMIT ?", (limit,)
            )
        except Exception:
            rows = []
            events_unavailable = True
        events = [{"ts": r[0], "name": r[1], "ip": r[2], "type": r[3]} for r in rows]
        basic_auth_enabled = bool(get_basic_auth_enabled()) if callable(get_basic_auth_enabled) else True
        tls_active = bool(get_tls_active()) if callable(get_tls_active) else False
        warnings = []
        if events_unavailable:
            warnings.append({
                "code": "events_unavailable",
                "message": "تعذّر تحميل سجل الأحداث",
            })
        if basic_auth_enabled and bool(get_dash_pw()) and not (tls_active or request.is_secure):
            warnings.append({
                "code": "basic_auth_without_tls",
                "message": "Basic Auth مفعّل بدون TLS؛ كلمة المرور قد تُرسل مع كل طلب. عطّله أو فعّل HTTPS.",
            })
        mfa_enabled = bool(get_mfa_secret()) if callable(get_mfa_secret) else False
        mfa_from_env = bool(mfa_secret_from_env()) if callable(mfa_secret_from_env) else bool(os.environ.get("NABD_MFA_SECRET"))
        if mfa_enabled and not mfa_from_env:
            warnings.append({
                "code": "mfa_secret_in_config",
                "message": "سرّ المصادقة الثنائية محفوظ في ملف الإعدادات. استخدم متغير البيئة NABD_MFA_SECRET بدلاً منه.",
            })
        tracker = get_ping_tracker() if callable(get_ping_tracker) else None
        if tracker and hasattr(tracker, "status"):
            ts = tracker.status()
            if ts.get("save_errors"):
                warnings.append({
                    "code": "alert_state_save_error",
                    "message": "تعذر حفظ حالة التنبيهات في قاعدة البيانات.",
                    "save_errors": ts.get("save_errors"),
                    "last_save_error": ts.get("last_save_error", ""),
                })
        return jsonify({
            "now": time.time(),
            "started": STARTED_AT,
            "interval": get_interval(),
            "live": get_live_seconds(),
            "version": VERSION,
            "counts": counts,
            "net": net,
            "snmp": snmp_block,
            "alerts": alert_counts(),
            "auth": bool(get_dash_pw()),
            "basic_auth_enabled": basic_auth_enabled,
            "warnings": warnings,
            "role": g.role,
            "devices": devs,
            "events": events,
        })

    @bp.route("/api/metrics/<name>")
    def api_metrics(name):
        rng = request.args.get("range", "24h")
        if rng not in SAMPLE_RANGES:
            return jsonify({"ok": False, "error": "مدة غير صالحة"}), 400
        return jsonify(metrics_series(name, rng))

    _alerts_cache = {"at": 0.0, "data": None}

    def _cached_active_alerts(max_age=10.0):
        now = time.monotonic()
        data = _alerts_cache["data"]
        if data is not None and now - _alerts_cache["at"] < max_age:
            return data
        data = active_alerts()
        _alerts_cache["data"] = data
        _alerts_cache["at"] = time.monotonic()
        return data

    @bp.route("/metrics")
    def prometheus_metrics():
        """تصدير مقاييس بصيغة Prometheus نصية لجمعها في Grafana وغيرها."""
        role = getattr(g, "role", None)
        if role not in (auth.ADMIN, auth.OPERATOR, auth.VIEWER):
            return Response("unauthorized\n", status=401, mimetype="text/plain; charset=utf-8")
        lines = []

        def add(name, help_text, metric_type, samples):
            lines.append(f"# HELP {name} {help_text}")
            lines.append(f"# TYPE {name} {metric_type}")
            for labels, value in samples:
                label_txt = ""
                if labels:
                    label_txt = "{" + ",".join(
                        f'{k}="{_prom_escape(v)}"' for k, v in labels.items()) + "}"
                lines.append(f"{name}{label_txt} {value}")

        with LOCK:
            devs = [dict(d) for d in DEVS.values()]
        with RUNTIME.snmp_lock:
            states = {n: dict(s) for n, s in RUNTIME.snmp_state.items() if s.get("ok")}

        add("nabd_up", "Nabd monitoring process is running", "gauge", [({}, 1)])
        add("nabd_build_info", "Nabd version information", "gauge",
            [({"version": VERSION}, 1)])
        add("nabd_device_up",
            "Effective device state (1=up, 0=down/unreachable/unknown)", "gauge",
            [({"device": d["name"], "name": d["name"], "kind": d.get("kind") or "device",
               "group": d.get("group") or ""}, 1 if d["eff"] == "up" else 0)
             for d in devs])
        add("nabd_device_rtt_ms", "Last measured RTT in milliseconds", "gauge",
            [({"device": d["name"], "name": d["name"]}, round(d["rtt"], 1))
             for d in devs if isinstance(d.get("rtt"), (int, float))])
        add("nabd_device_cpu_percent", "SNMP CPU usage percentage", "gauge",
            [({"device": n, "name": n}, round(s["summary"]["cpu"], 1))
             for n, s in states.items()
             if isinstance((s.get("summary") or {}).get("cpu"), (int, float))])
        add("nabd_device_memory_percent", "SNMP memory usage percentage", "gauge",
            [({"device": n, "name": n}, round(s["summary"]["mem_pct"], 1))
             for n, s in states.items()
             if isinstance((s.get("summary") or {}).get("mem_pct"), (int, float))])
        add("nabd_device_traffic_in_bps", "Inbound traffic bits per second", "gauge",
            [({"device": n, "name": n}, round(s["summary"]["in_bps"], 1))
             for n, s in states.items()
             if isinstance((s.get("summary") or {}).get("in_bps"), (int, float))])
        add("nabd_device_traffic_out_bps", "Outbound traffic bits per second", "gauge",
            [({"device": n, "name": n}, round(s["summary"]["out_bps"], 1))
             for n, s in states.items()
             if isinstance((s.get("summary") or {}).get("out_bps"), (int, float))])
        total = {"up": 0, "down": 0, "unreachable": 0, "unknown": 0}
        for d in devs:
            total[d["eff"]] = total.get(d["eff"], 0) + 1
        add("nabd_devices_total", "Devices by effective state", "gauge",
            [({"state": k}, v) for k, v in total.items()])
        add("nabd_devices_up", "Devices currently up", "gauge", [({}, total.get("up", 0))])
        add("nabd_devices_down", "Devices currently down or unreachable", "gauge",
            [({}, total.get("down", 0) + total.get("unreachable", 0))])

        publisher = get_publisher() if callable(get_publisher) else None
        if publisher and hasattr(publisher, "status"):
            ps = publisher.status()
            add("nabd_publisher_pending", "Pending results in publisher queue", "gauge",
                [({}, ps.get("pending", 0))])
            add("nabd_publisher_dropped_total", "Dropped results because queue is full", "counter",
                [({}, ps.get("dropped", 0))])
            add("nabd_publisher_processed_total", "Results processed by publisher", "counter",
                [({}, ps.get("processed", 0))])
            add("nabd_publisher_subscriber_errors_total", "Publisher subscriber errors", "counter",
                [({}, ps.get("subscriber_errors", 0))])

        tracker = get_ping_tracker() if callable(get_ping_tracker) else None
        if tracker and hasattr(tracker, "status"):
            ts = tracker.status()
            add("nabd_alert_state_save_errors_total", "Alert state DB save errors", "counter",
                [({}, ts.get("save_errors", 0))])

        try:
            alerts = _cached_active_alerts()
            counts = alerts.get("counts") or {}
            add("nabd_alerts_active", "Active alerts by severity", "gauge",
                [({"severity": k}, counts.get(k, 0))
                 for k in ("critical", "warning")])
            add("nabd_alerts_unacked", "Active alerts not acknowledged", "gauge",
                [({}, counts.get("unacked", 0))])
            add("nabd_maintenance_active", "Devices under maintenance", "gauge",
                [({}, len(alerts.get("maintenance") or []))])
        except Exception:
            pass
        return Response("\n".join(lines) + "\n",
                        mimetype="text/plain; version=0.0.4; charset=utf-8")

    @bp.route("/api/reports")
    def api_reports():
        rng = request.args.get("range", "24h")
        if rng not in SAMPLE_RANGES:
            return jsonify({"ok": False, "error": "مدة غير صالحة"}), 400
        return jsonify(sla_report(rng))

    @bp.route("/api/summary")
    def api_summary():
        compact = str(request.args.get('compact') or request.args.get('view') or '').lower() in ('1','true','compact','widget')
        rng = request.args.get("range", "24h")
        if compact:
            with LOCK:
                devs = [dict(d) for d in DEVS.values()]
            up = sum(1 for d in devs if str(d.get('eff')).lower() == 'up')
            down = sum(1 for d in devs if str(d.get('eff')).lower() in ('down','unreachable'))
            maint = sum(1 for d in devs if str(d.get('eff')).lower() == 'maintenance')
            total = len(devs)
            return jsonify({
                'ok': True,
                'total': total,
                'up': up,
                'down': down,
                'maintenance': maint,
                'unknown': max(0, total - up - down - maint),
                'updated_at': time.time(),
            })
        if rng not in SAMPLE_RANGES:
            return jsonify({"ok": False, "error": "مدة غير صالحة"}), 400
        return jsonify(smart_summary(rng))

    @bp.route("/api/widget/summary")
    def api_widget_summary():
        with LOCK:
            devs = [dict(d) for d in DEVS.values()]
        up = sum(1 for d in devs if str(d.get('eff')).lower() == 'up')
        down = sum(1 for d in devs if str(d.get('eff')).lower() in ('down','unreachable'))
        maint = sum(1 for d in devs if str(d.get('eff')).lower() == 'maintenance')
        total = len(devs)
        return jsonify({'ok': True, 'total': total, 'up': up, 'down': down, 'maintenance': maint, 'unknown': max(0, total-up-down-maint), 'updated_at': time.time()})

    @bp.route("/api/reports/send", methods=["POST"])
    def api_reports_send():
        guard = write_guard() if callable(write_guard) else None
        if guard:
            return guard
        data = request.get_json(silent=True) or {}
        rng = str(data.get("range") or "24h").strip().lower()
        if rng not in SAMPLE_RANGES:
            return jsonify({"ok": False, "error": "مدة غير صالحة"}), 400
        if not callable(maybe_send_scheduled_report):
            return jsonify({"ok": False, "error": "ميزة إرسال التقارير غير مفعلة"}), 500
        try:
            res = maybe_send_scheduled_report(force=True, range_key=rng)
            if not isinstance(res, dict):
                res = {"ok": True, "result": res}
            res.setdefault("ok", True)
            res.setdefault("range", rng)
            return jsonify(res)
        except Exception as e:
            return jsonify({"ok": False, "error": str(e)}), 500

    @bp.route("/api/reports/export")
    def api_reports_export():
        rng = request.args.get("range", "24h")
        if rng not in SAMPLE_RANGES:
            return jsonify({"ok": False, "error": "مدة غير صالحة"}), 400
        fmt = str(request.args.get("format") or "csv").lower()
        rep = sla_report(rng) or {"devices": [], "summary": {}, "top_down": []}
        if fmt in ("pdf", "html", "print"):
            s = rep.get("summary") or {}
            rows = rep.get("devices") or []
            top = rep.get("top_down") or []
            branding = (get_report_branding() if callable(get_report_branding) else {}) or {}
            org_name = str(branding.get("org_name") or "نبض").strip() or "نبض"
            logo_url = str(branding.get("logo_url") or "").strip()
            if logo_url and not (logo_url.startswith(("http://", "https://", "/"))):
                logo_url = ""
            def esc(v):
                return (str(v if v is not None else "—")
                        .replace("&", "&amp;")
                        .replace("<", "&lt;")
                        .replace(">", "&gt;")
                        .replace('"', "&quot;")
                        .replace("'", "&#39;"))
            def pct(v): return "—" if v is None else f"{v}%"
            def sec(v): return "—" if v in (None, "") else fmt_dur(float(v))
            now = datetime.now().strftime("%Y-%m-%d %H:%M")
            tr = []
            for d in rows:
                tr.append("<tr>" + "".join(f"<td>{esc(x)}</td>" for x in [
                    d.get("name"), d.get("ip"), d.get("group"), pct(d.get("pct")),
                    d.get("avg_rtt"), d.get("outages"), sec(d.get("downtime")),
                    sec(d.get("mttr")), sec(d.get("mtbf")), pct(d.get("coverage_pct")),
                    d.get("samples")]) + "</tr>")
            top_tr = []
            for d in top:
                top_tr.append("<tr>" + "".join(f"<td>{esc(x)}</td>" for x in [
                    d.get("name"), d.get("group"), d.get("outages"), sec(d.get("downtime")),
                    sec(d.get("mttr")), pct(d.get("pct"))]) + "</tr>")
            logo_html = f'<img src="{esc(logo_url)}" alt="logo" style="height:52px;max-width:180px;object-fit:contain">' if logo_url else ''
            html = f"""<!doctype html><html lang=ar dir=rtl><head><meta charset=utf-8><script>try{{var l=new URLSearchParams(location.search).get("lang")||localStorage.getItem("nabd.lang");if(l==="en"){{document.documentElement.lang="en";document.documentElement.dir="ltr"}}}}catch(e){{}}</script>
<title>تقرير SLA - {esc(org_name)}</title>
<style>
body{{font-family:Tahoma,Arial,sans-serif;margin:24px;color:#111;background:#fff}}
h1{{margin:0 0 6px;font-size:22px}} .mut{{color:#555;font-size:13px;margin-bottom:16px}}
.cards{{display:flex;gap:10px;flex-wrap:wrap;margin:14px 0}}
.card{{border:1px solid #ccd3dd;border-radius:10px;padding:10px 14px;min-width:140px}}
.card b{{display:block;font-size:20px;margin-top:4px}}
table{{width:100%;border-collapse:collapse;font-size:12px;margin-top:10px}}
th,td{{border:1px solid #d6dce5;padding:6px 8px;text-align:right;white-space:nowrap}}
th{{background:#f3f6fa}} tr:nth-child(even){{background:#fafbfd}}
@media print{{.no-print{{display:none}} body{{margin:10mm}}}}
.bar{{margin:10px 0}}
.brand{{display:flex;align-items:center;gap:14px;margin-bottom:8px}}
button{{padding:8px 14px;border:1px solid #999;border-radius:8px;background:#fff;cursor:pointer}}
</style></head><body>
<div class="no-print bar"><button onclick="window.print()">حفظ كـ PDF / طباعة</button></div>
<div class="brand">{logo_html}<div><h1>تقرير توفر الخدمة (SLA) — {esc(org_name)}</h1>
<div class=mut>المدة: {esc(rng)} · تم الإنشاء: {esc(now)} · الفترة: {esc(datetime.fromtimestamp(rep.get('since',0)).strftime('%Y-%m-%d %H:%M'))} → {esc(datetime.fromtimestamp(rep.get('until',0)).strftime('%Y-%m-%d %H:%M'))}</div></div></div>
<div class=cards>
  <div class=card>الأجهزة<b>{esc(s.get('devices',0))}</b></div>
  <div class=card>المراقَبة<b>{esc(s.get('monitored',0))}</b></div>
  <div class=card>متوسط التوفر<b>{pct(s.get('pct'))}</b></div>
  <div class=card>الانقطاعات<b>{esc(s.get('outages',0))}</b></div>
  <div class=card>زمن التوقف الكلي<b>{sec(s.get('downtime'))}</b></div>
  <div class=card>MTTR<b>{sec(s.get('mttr'))}</b></div>
  <div class=card>MTBF (متوسط)<b>{sec(s.get('mtbf'))}</b></div>
  <div class=card>تغطية القياس<b>{pct(s.get('coverage_pct'))}</b></div>
</div>
<h2 style="font-size:15px;margin:18px 0 6px">أكثر الأجهزة سقوطاً</h2>
<table><thead><tr><th>الجهاز</th><th>المجموعة</th><th>انقطاعات</th><th>زمن التوقف</th><th>MTTR</th><th>التوفر</th></tr></thead>
<tbody>{"".join(top_tr) or '<tr><td colspan=6>لا توجد بيانات</td></tr>'}</tbody></table>
<h2 style="font-size:15px;margin:18px 0 6px">تفاصيل الأجهزة</h2>
<table><thead><tr><th>الجهاز</th><th>IP</th><th>المجموعة</th><th>التوفر</th><th>RTT</th><th>انقطاعات</th><th>التوقف</th><th>MTTR</th><th>MTBF</th><th>تغطية القياس</th><th>عينات</th></tr></thead>
<tbody>{"".join(tr) or '<tr><td colspan=11>لا توجد بيانات</td></tr>'}</tbody></table>
<script src="/static/i18n.js" defer></script></body></html>"""
            return Response(html, mimetype="text/html; charset=utf-8",
                            headers={"Content-Disposition": f'inline; filename="nabd-sla-{rng}.html"'})

        lang = request_language(request.args, request.headers,
                                default=get_language() if callable(get_language) else "ar")
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(translate_row(["الجهاز", "IP", "المجموعة", "التوفر %", "متوسط التأخير ms",
                    "انقطاعات", "زمن التوقف (ثانية)", "MTTR (ثانية)", "MTBF (ثانية)", "CPU %",
                    "الذاكرة %", "ذروة الدخول bps", "ذروة الخروج bps", "صيانة (ثانية)",
                    "تغطية القياس %", "عينات قديمة مجهولة النتيجة", "العينات"], lang))
        for d in rep["devices"]:
            w.writerow(translate_row([d["name"], d["ip"], d["group"], d["pct"], d["avg_rtt"],
                        d["outages"], d["downtime"], d["mttr"], d.get("mtbf"), d["avg_cpu"],
                        d["avg_mem"], d["peak_in"], d["peak_out"],
                        d.get("maintenance", 0), d.get("coverage_pct"),
                        d.get("legacy_unknown_samples", 0), d["samples"]], lang))
        return Response("\ufeff" + buf.getvalue(),
                        mimetype="text/csv; charset=utf-8",
                        headers={"Content-Disposition":
                                 f'attachment; filename="nabd-sla-{rng}.csv"'})

    def _public_status_payload():
        with LOCK:
            devs = [dict(d) for d in DEVS.values()]
        def bucket(label, match):
            items = [d for d in devs if match(d)]
            up = sum(1 for d in items if str(d.get("eff")).lower() == "up")
            down = sum(1 for d in items if str(d.get("eff")).lower() in ("down", "unreachable"))
            total = len(items)
            if total == 0:
                state = "unknown"
            elif down == 0:
                state = "ok"
            elif up == 0:
                state = "down"
            else:
                state = "degraded"
            return {"label": label, "state": state, "up": up, "down": down, "total": total}
        services = [
            bucket("الإنترنت", lambda d: str(d.get("kind") or "").lower() in ("internet", "wan", "gateway") or "إنترنت" in str(d.get("group") or "")),
            bucket("الشبكة الداخلية", lambda d: str(d.get("kind") or "").lower() in ("router", "switch", "ap", "mikrotik", "cisco", "ubiquiti", "ubnt") or any(x in str(d.get("group") or "") for x in ("شبك", "Core", "داخلي"))),
            bucket("السيرفرات والخدمات", lambda d: str(d.get("kind") or "").lower() in ("server", "service", "vm", "host") or any(x in str(d.get("group") or "") for x in ("سيرفر", "خدم"))),
        ]
        any_down = any(s["state"] == "down" for s in services)
        any_deg = any(s["state"] == "degraded" for s in services)
        overall = "down" if any_down else ("degraded" if any_deg else "ok")
        return {"ok": True, "overall": overall, "updated_at": time.time(), "services": services, "note": "هذه الصفحة تعرض حالة عامة فقط دون تفاصيل حساسة."}

    @bp.route("/api/public-status")
    def api_public_status():
        return jsonify(_public_status_payload())

    @bp.route("/status")
    def public_status_page():
        p = _public_status_payload()
        def pill(state):
            m = {"ok": ("متاح", "#1f9d55"), "degraded": ("تأثر جزئي", "#d97706"), "down": ("متعطل", "#dc2626"), "unknown": ("غير معروف", "#6b7280")}
            label, color = m.get(state, m["unknown"])
            return f'<span style="display:inline-block;padding:4px 10px;border-radius:999px;background:{color}22;color:{color};font-weight:700">{label}</span>'
        rows = []
        for sv in p["services"]:
            rows.append(f"<tr><td style='padding:13px 10px;border-bottom:1px solid #243247'>{sv['label']}</td><td style='padding:13px 10px;border-bottom:1px solid #243247'>{pill(sv['state'])}</td><td style='padding:13px 10px;border-bottom:1px solid #243247;color:#9aacbf'>{sv['up']}/{sv['total']} متاح</td></tr>")
        html = f"""<!doctype html><html lang=ar dir=rtl><head><meta charset=utf-8><script>try{{var l=new URLSearchParams(location.search).get("lang")||localStorage.getItem("nabd.lang");if(l==="en"){{document.documentElement.lang="en";document.documentElement.dir="ltr"}}}}catch(e){{}}</script><meta name=viewport content="width=device-width,initial-scale=1"><meta http-equiv=refresh content=30><title>حالة الخدمة - نبض</title>
<style>
body{{margin:0;min-height:100vh;background:radial-gradient(ellipse 60% 45% at 15% 0%,rgba(74,141,247,.16),transparent 60%),linear-gradient(180deg,#0a1018,#101925);color:#edf3fb;font-family:system-ui,"Segoe UI",Tahoma,Arial,sans-serif}}
.wrap{{max-width:940px;margin:42px auto;padding:0 18px}}
.card{{background:#141d2a;border:1px solid #2a3a52;border-radius:22px;padding:26px;box-shadow:0 20px 50px rgba(0,0,0,.25)}}
.head{{display:flex;justify-content:space-between;gap:14px;align-items:center;flex-wrap:wrap;margin-bottom:18px}}
.brand{{display:flex;align-items:center;gap:12px}}
.logo{{width:44px;height:44px;border-radius:14px;display:grid;place-items:center;background:linear-gradient(135deg,#4a8df7,#7c6cff);color:#fff;font-weight:800}}
table{{width:100%;border-collapse:collapse;margin-top:8px}}
th{{text-align:right;padding:12px 10px;color:#9aacbf;font-size:12px;border-bottom:1px solid #2a3a52}}
.mut{{color:#9aacbf}} h1{{margin:0 0 4px;font-size:30px}} .sub{{color:#9aacbf;font-size:13px}}
.foot{{margin-top:16px;color:#9aacbf;font-size:12px}}
</style></head>
<body><div class=wrap><div class=card><div class=head><div class=brand><div class=logo>ن</div><div><h1>حالة الخدمات</h1><div class=sub>صفحة عامة مبسطة — بدون تفاصيل حساسة</div></div></div><div>{pill(p['overall'])}</div></div>
<table><thead><tr><th>الخدمة</th><th>الحالة</th><th>الملخص</th></tr></thead><tbody>{''.join(rows) or '<tr><td colspan=3 class=mut style="padding:14px">لا توجد بيانات</td></tr>'}</tbody></table>
<div class=foot>آخر تحديث: {time.strftime('%Y-%m-%d %H:%M:%S')} · يتم التحديث تلقائيًا</div></div></div><script src="/static/i18n.js" defer></script></body></html>"""
        return Response(html, mimetype="text/html; charset=utf-8")

    @bp.route("/healthz")
    def healthz():
        db_ok = True
        try:
            db_exec("SELECT 1")
        except Exception:
            db_ok = False
        with LOCK:
            devices = len(DEVS)
            net = NET["state"]
        return jsonify({"ok": db_ok, "time": time.time(), "devices": devices, "net": net})

    @bp.route("/api/health/system")
    def api_health_system():
        """صحة النظام: التطبيق، دورة الفحص، SNMP، قاعدة البيانات، والنسخ."""
        now = time.time()
        with LOCK:
            devs = list(DEVS.values())
        counts = {"total": len(devs), "up": 0, "down": 0, "unreachable": 0, "unknown": 0}
        for d in devs:
            counts[d["eff"]] = counts.get(d["eff"], 0) + 1
        with RUNTIME.snmp_lock:
            poll = dict(RUNTIME.snmp_poll_state)
            sources = [{"name": n, "ok": bool(s.get("ok")), "at": s.get("at"),
                        "error": str(s.get("error") or "")}
                       for n, s in RUNTIME.snmp_state.items()]
        sources.sort(key=lambda x: -(x["at"] or 0))
        # self-monitoring (best-effort, no secrets)
        sse = {}
        try:
            from backend.api.alerts import SSE_STATS
            sse = dict(SSE_STATS)
        except Exception:
            sse = {}
        queues = {}
        try:
            for name, q in (("telegram", getattr(RUNTIME, 'outq', None)), ("email", getattr(RUNTIME, 'emailq', None)), ("webhook", getattr(RUNTIME, 'hookq', None)), ("sms", getattr(RUNTIME, 'smsq', None))):
                queues[name] = q.qsize() if q is not None and hasattr(q, 'qsize') else None
        except Exception:
            queues = {}
        publisher = {}
        try:
            pub = get_publisher() if callable(get_publisher) else None
            q = getattr(pub, '_queue', None) if pub is not None else None
            publisher = {"enabled": bool(pub), "queue_size": (q.qsize() if q is not None and hasattr(q,'qsize') else None)}
        except Exception:
            publisher = {}
        data = {
            "ok": True, "now": now,
            "app": {"version": VERSION, "started": STARTED_AT,
                    "uptime": max(0, now - STARTED_AT), "pid": os.getpid()},
            "devices": counts,
            "monitor": {"interval": get_interval(), "last_cycle": LAST_CYCLE["at"],
                        "duration": LAST_CYCLE["duration"],
                        "workers": get_workers()},
            "snmp": {"enabled": bool(get_snmp_on()), "poll": poll,
                     "sources_ok": sum(1 for s in sources if s["ok"]),
                     "sources_bad": sum(1 for s in sources if not s["ok"]),
                     "sources": sources[:60]},
            "maintenance": len(maintenance_map()),
            "alerts": alert_counts(),
            "self": {"sse": sse, "queues": queues, "publisher": publisher},
            "role": g.role,
        }
        if g.role != auth.VIEWER:
            try:
                data["db"] = DBM.status()
            except Exception as e:
                data["db"] = {"error": str(e)}
            try:
                data["backup_dir"] = DBM.backup_dir
                data["backups"] = len(DBM.list_backups())
                data["external_backup"] = DBM.external_dir or ""
            except Exception:
                pass
        return jsonify(data)

    @bp.route("/api/collector/status")
    def api_collector_status():
        """حالة محرك الفحص المستقل (للوحة والمراقبة الخارجية)."""
        publisher = get_publisher() if callable(get_publisher) else None
        payload = collector_payload(COLLECTOR_SERVICE, publisher)
        tracker = get_ping_tracker()
        if tracker is not None:
            with LOCK:
                names = list(DEVS)
            payload["failures"] = {name: tracker.failures(name) for name in names}
            if hasattr(tracker, "status"):
                payload["tracker"] = tracker.status()
        return jsonify(payload)

    @bp.route("/api/service-quality")
    def api_service_quality():
        items = []
        try:
            if callable(service_quality_get):
                items = service_quality_get() or []
        except Exception as e:
            return jsonify({"ok": False, "error": str(e)}), 500
        return jsonify({"ok": True, "items": items})

    @bp.route("/favicon.svg")
    @bp.route("/favicon.ico")
    def favicon():
        return Response(FAVICON, mimetype="image/svg+xml",
                        headers={"Cache-Control": "public, max-age=86400"})

    @bp.route("/")
    def index():
        return Response(page(), mimetype="text/html")

    @bp.route("/noc")
    def noc():
        return Response(page(), mimetype="text/html")

    @bp.route("/kiosk")
    def kiosk():
        return Response(page(), mimetype="text/html")

    app.register_blueprint(bp)
    return bp
