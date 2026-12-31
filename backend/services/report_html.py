# -*- coding: utf-8 -*-
"""تقرير SLA بصيغة HTML والتقارير المجدولة.

انتقلت من nabd.py (تقسيم الملفات الكبيرة). حالة التطبيق تُقرأ عبر
configure(get=...) من فضاء أسماء nabd عند كل استدعاء.
"""
import time
from datetime import datetime

_GET = None


def configure(*, get):
    global _GET
    _GET = get


def _g(name):
    return _GET(name)


_REPORT_SCHED_LAST = None

def _report_html(range_key="24h"):
    rep = _g('sla_report')(range_key) or {"devices": [], "summary": {}, "top_down": []}
    s = rep.get("summary") or {}
    rows = rep.get("devices") or []
    top = rep.get("top_down") or []
    branding = (_g('CFG').get("reports") or {}) if isinstance(_g('CFG'), dict) else {}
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
    def sec(v): return "—" if v in (None, "") else _g('fmt_dur')(float(v))
    now = datetime.now().strftime("%Y-%m-%d %H:%M")
    tr = []
    for d in rows:
        tr.append("<tr>" + "".join(f"<td>{esc(x)}</td>" for x in [
            d.get("name"), d.get("ip"), d.get("group"), pct(d.get("pct")),
            d.get("avg_rtt"), d.get("outages"), sec(d.get("downtime")),
            sec(d.get("mttr")), sec(d.get("mtbf")), d.get("samples")]) + "</tr>")
    top_tr = []
    for d in top:
        top_tr.append("<tr>" + "".join(f"<td>{esc(x)}</td>" for x in [
            d.get("name"), d.get("group"), d.get("outages"), sec(d.get("downtime")),
            sec(d.get("mttr")), pct(d.get("pct"))]) + "</tr>")
    logo_html = f'<img class="s-91ce442e" src="{esc(logo_url)}" alt="logo">' if logo_url else ''
    html = """<!doctype html><html lang=ar dir=rtl><head><meta charset=utf-8><script src="/static/boot.js"></script>
<title>تقرير SLA - {org}</title>
<link rel="stylesheet" href="/static/report.css"></head><body>
<div class="brand">{logo}<div><h1>تقرير توفر الخدمة (SLA) — {org}</h1>
<div class=mut>المدة: {rng} · تم الإنشاء: {now} · الفترة: {since} → {until}</div></div></div>
<div class=cards>
  <div class=card>الأجهزة<b>{devices}</b></div>
  <div class=card>المراقَبة<b>{monitored}</b></div>
  <div class=card>متوسط التوفر<b>{pct_sum}</b></div>
  <div class=card>الانقطاعات<b>{outages}</b></div>
  <div class=card>زمن التوقف الكلي<b>{downtime}</b></div>
  <div class=card>MTTR<b>{mttr}</b></div>
  <div class=card>تغطية القياس<b>{coverage}</b></div>
</div>
<h2 class="s-09499613">أكثر الأجهزة سقوطاً</h2>
<table><thead><tr><th>الجهاز</th><th>المجموعة</th><th>انقطاعات</th><th>زمن التوقف</th><th>MTTR</th><th>التوفر</th></tr></thead>
<tbody>{top_rows}</tbody></table>
<h2 class="s-09499613">تفاصيل الأجهزة</h2>
<table><thead><tr><th>الجهاز</th><th>IP</th><th>المجموعة</th><th>التوفر</th><th>RTT</th><th>انقطاعات</th><th>التوقف</th><th>MTTR</th><th>MTBF</th><th>عينات</th></tr></thead>
<tbody>{rows}</tbody></table>
<script src="/static/i18n.js" defer></script></body></html>""".format(
        org=esc(org_name), logo=logo_html, rng=esc(range_key), now=esc(now),
        since=esc(datetime.fromtimestamp(rep.get('since',0)).strftime('%Y-%m-%d %H:%M')),
        until=esc(datetime.fromtimestamp(rep.get('until',0)).strftime('%Y-%m-%d %H:%M')),
        devices=esc(s.get('devices',0)), monitored=esc(s.get('monitored',0)),
        pct_sum=pct(s.get('pct')), outages=esc(s.get('outages',0)),
        downtime=sec(s.get('downtime')), mttr=sec(s.get('mttr')),
        coverage=pct(s.get('coverage_pct')),
        top_rows="".join(top_tr) or '<tr><td colspan=6>لا توجد بيانات</td></tr>',
        rows="".join(tr) or '<tr><td colspan=10>لا توجد بيانات</td></tr>')
    return html

def _build_scheduled_report_message(range_key="24h"):
    rep = _g('sla_report')(range_key) or {}
    s = rep.get("summary") or {}
    top = (rep.get("top_down") or [])[:5]
    lines = [
        f"تقرير Nabd المجدول ({range_key})",
        f"الأجهزة: {s.get('devices',0)} | المراقبة: {s.get('monitored',0)} | التوفر: {s.get('pct','—')}%",
        f"الانقطاعات: {s.get('outages',0)} | زمن التوقف: {_g('fmt_dur')(s.get('downtime') or 0)} | MTTR: {_g('fmt_dur')(s.get('mttr') or 0) if s.get('mttr') is not None else '—'}",
    ]
    if top:
        lines.append("أكثر الأجهزة مشاكل:")
        for d in top:
            lines.append(f"- {d.get('name','?')}: انقطاعات {d.get('outages',0)}، توقف {_g('fmt_dur')(d.get('downtime') or 0)}")
    return "\n".join(lines)

def maybe_send_scheduled_report(now=None, force=False, range_key=None):
    global _REPORT_SCHED_LAST
    cfg = (_g('CFG').get("reports") or {}) if isinstance(_g('CFG'), dict) else {}
    if not force and not bool(cfg.get("schedule_enabled")):
        return {"ok": True, "skipped": "disabled"}
    dt = datetime.fromtimestamp(now or time.time())
    freq = str(cfg.get("schedule_frequency") or "daily").lower()
    hour = int(cfg.get("schedule_hour", 8) or 0)
    minute = int(cfg.get("schedule_minute", 0) or 0)
    rng = str(range_key or cfg.get("schedule_range") or "24h")
    slot = dt.strftime("%Y-%m-%d") + f"-{hour:02d}:{minute:02d}-{freq}-{rng}"
    if freq == "weekly":
        target_day = int(cfg.get("schedule_day_of_week", 0) or 0) % 7
        if dt.weekday() != target_day and not force:
            return {"ok": True, "skipped": "day"}
        slot = dt.strftime("%Y-W%W") + f"-{target_day}-{hour:02d}:{minute:02d}-{freq}-{rng}"
    if not force:
        if (dt.hour, dt.minute) != (hour, minute):
            return {"ok": True, "skipped": "time"}
        if _REPORT_SCHED_LAST == slot:
            return {"ok": True, "skipped": "already"}
    msg = _build_scheduled_report_message(rng)
    _g('notify')(msg, "daily_report")
    _REPORT_SCHED_LAST = slot
    return {"ok": True, "sent": True, "slot": slot, "range": rng, "message": msg}
