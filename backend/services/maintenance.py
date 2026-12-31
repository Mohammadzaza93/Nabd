# -*- coding: utf-8 -*-
"""نوافذ الصيانة: كتم التنبيهات مجدولاً ويدوياً وحساب مددها.

انتقلت من nabd.py (تقسيم الملفات الكبيرة). حالة التطبيق تُقرأ عبر
configure(get=...) من فضاء أسماء nabd عند كل استدعاء.
"""
import time
from datetime import datetime

from backend.config import _as_int

_GET = None


def configure(*, get):
    global _GET
    _GET = get


def _g(name):
    return _GET(name)


def maintenance_map():
    now = time.time()
    try:
        rows = _g('db_exec')("SELECT name, until FROM maintenance WHERE until > ?", (now,))
        return {r[0]: r[1] for r in rows}
    except Exception:
        return {}


def maintenance_until(name):
    try:
        rows = _g('db_exec')("SELECT until FROM maintenance WHERE name=?", (name,))
        return rows[0][0] if rows and rows[0][0] > time.time() else 0
    except Exception:
        return 0


def maintenance_scope_names(scope):
    """يحل نطاق الصيانة إلى أسماء أجهزة موجودة في الجرد.

    يقبل: اسم جهاز، ``group:اسم القسم``، ``kind:نوع الجهاز``، أو ``all``.
    """
    scope = str(scope or "").strip()
    if not scope:
        return []
    with _g('LOCK'):
        devices = [dict(d) for d in _g('DEVS').values()]
    if scope == "all":
        return sorted(d.get("name") for d in devices if d.get("name"))
    if scope.startswith("group:"):
        group = scope[6:].strip()
        return sorted(d.get("name") for d in devices
                      if (d.get("group") or "") == group and d.get("name"))
    if scope.startswith("kind:"):
        kind = scope[5:].strip().lower()
        return sorted(d.get("name") for d in devices
                      if str(d.get("kind") or "").lower() == kind and d.get("name"))
    if scope.startswith("device:"):
        scope = scope[7:].strip()
    return [scope] if any(d.get("name") == scope for d in devices) else []


def latest_maint_row(name):
    """آخر نافذة صيانة يدوية (خارج الجدولة) لجهاز."""
    try:
        rows = _g('db_exec')("SELECT id, started, ended FROM maintenance_log "
                       "WHERE name=? AND schedule_id IS NULL "
                       "ORDER BY started DESC LIMIT 1", (name,))
        return rows[0] if rows else None
    except Exception:
        return None


def recompute_maintenance(name):
    """يعيد بناء حالة الصيانة الفعلية من نوافذ السجل (يدوي/مجدول/محدد)."""
    now = time.time()
    try:
        rows = _g('db_exec')("SELECT MAX(ended) FROM maintenance_log "
                       "WHERE name=? AND ended>?", (name, now))
        end = rows[0][0] if rows and rows[0][0] else 0
    except Exception:
        end = 0
    try:
        if end > now:
            _g('DBM').upsert("maintenance", {"name": name, "until": end}, conflict="name")
            return float(end)
        _g('db_exec')("DELETE FROM maintenance WHERE name=?", (name,))
    except Exception:
        pass
    return 0


def set_maintenance(name, minutes):
    """يفعّل/يوقف الصيانة، ويسجّل نافذتها الزمنية لاستبعادها من تقارير SLA."""
    minutes = _as_int(minutes, 0, 0)
    now = time.time()
    if minutes <= 0:
        # الإيقاف اليدوي ينهي أي نافذة نشطة لهذا الجهاز (يدوية أو مجدولة)
        _g('db_exec')("UPDATE maintenance_log SET ended=? WHERE name=? AND ended>?",
                (now, name, now))
        _g('db_exec')("DELETE FROM maintenance WHERE name=?", (name,))
        return 0
    until = now + min(minutes, 60 * 24 * 60) * 60
    row = latest_maint_row(name)
    if row and (row[2] or 0) > now:
        _g('db_exec')("UPDATE maintenance_log SET ended=? WHERE id=?", (until, row[0]))
    else:
        _g('db_exec')("INSERT INTO maintenance_log(name, started, ended) VALUES (?,?,?)",
                (name, now, until))
    return recompute_maintenance(name)


MAINT_SCHED_DONE = {}

def apply_maintenance_schedules(now=None):
    """يفعّل نوافذ الصيانة (الأسبوعية المتكررة والمحددة) عند حلول وقتها.

    النطاق: اسم جهاز، ``group:اسم المجموعة``، ``kind:نوع الجهاز`` أو ``all``.
    النافذة المحددة تستخدم ``starts_at``/``ends_at`` المطلقين، والأسبوعية تستخدم
    ``weekday``/``start_min``/``duration_min``. تُسجَّل النافذة في maintenance_log
    مع ``schedule_id`` حتى تُستبعد من تقارير SLA وتُمكن إلغاؤها لاحقاً.
    """
    now = now or time.time()
    try:
        rows = _g('db_exec')("SELECT id, scope, weekday, start_min, duration_min, "
                       "starts_at, ends_at FROM maintenance_schedule WHERE enabled=1")
    except Exception:
        return 0
    if not rows:
        return 0
    dt = datetime.fromtimestamp(now)
    applied = 0
    for sid, scope, weekday, start_min, duration_min, starts_at, ends_at in rows:
        if starts_at is not None and ends_at is not None:
            # نافذة محددة بوقت مطلق
            try:
                start, end = float(starts_at), float(ends_at)
            except (TypeError, ValueError):
                continue
            done_key = f"o{sid}"
        else:
            # نافذة أسبوعية متكررة
            try:
                if int(weekday) != dt.weekday():
                    continue
                midnight = dt.replace(hour=0, minute=0, second=0, microsecond=0).timestamp()
                start = midnight + int(start_min) * 60
                end = start + max(5, int(duration_min)) * 60
            except (TypeError, ValueError):
                continue
            done_key = f"w{sid}"
        if not (start <= now < end):
            continue
        if MAINT_SCHED_DONE.get(done_key) == start:
            continue
        names = maintenance_scope_names(scope)
        for name in names:
            if end <= maintenance_until(name):
                continue
            try:
                _g('DBM').upsert("maintenance", {"name": name, "until": end}, conflict="name")
                _g('db_exec')("INSERT INTO maintenance_log(name, started, ended, schedule_id) "
                        "VALUES (?,?,?,?)", (name, start, end, sid))
            except Exception as e:
                _g('log')(f"تعذر تفعيل صيانة مجدولة لـ {name}: {e}")
                continue
            with _g('LOCK'):
                ip = (_g('DEVS').get(name) or {}).get("ip", "-")
            _g('log_event')(now, name, ip, "maintenance_on")
            applied += 1
        MAINT_SCHED_DONE[done_key] = start
    if applied:
        _g('log')(f"بدأت صيانة مجدولة لـ {applied} جهاز")
        _g('bump_status')()
    return applied


def maintenance_windows(name, since, until=None):
    """نوافذ الصيانة التي تقاطع الفترة المطلوبة، داخل حدودها ومدموجة."""
    until = time.time() if until is None else until
    if until <= since:
        return []
    try:
        rows = _g('db_exec')("SELECT started, ended FROM maintenance_log "
                       "WHERE name=? AND ended>? AND started<?", (name, since, until))
    except Exception:
        return []
    spans = []
    for start, end in rows:
        a, b = max(start, since), min(end, until)
        if b > a:
            spans.append((a, b))
    spans.sort()
    merged = []
    for a, b in spans:
        if merged and a <= merged[-1][1]:
            if b > merged[-1][1]:
                merged[-1] = (merged[-1][0], b)
        else:
            merged.append((a, b))
    return merged


def maintenance_seconds(name, since, until=None):
    return sum(b - a for a, b in maintenance_windows(name, since, until))


def suppressed(name):
    """يتخطى الإشعارات أثناء وضع الصيانة."""
    return maintenance_until(name) > time.time()
