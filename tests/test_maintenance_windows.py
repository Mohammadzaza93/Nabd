#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""اختبار نوافذ الصيانة المحددة بوقت: النطاقات، الكتم، SLA، والإلغاء."""
import importlib.util
import os
import pathlib
import sys
import tempfile
import time

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
TMP = pathlib.Path(tempfile.mkdtemp(prefix="nabd-maint-window-"))
os.environ["NABD_HOME"] = str(TMP)
sys.path.insert(0, str(ROOT))

cfg = yaml.safe_load((ROOT / "config.example.yaml").read_text(encoding="utf-8"))
cfg["database"] = {"driver": "sqlite", "sqlite_path": "w.db",
                   "backup": {"dir": "backups", "enabled": False}}
cfg["snmp"]["enabled"] = False
cfg["metrics"]["enabled"] = False
cfg["dashboard"]["password"] = ""
(TMP / "config.yaml").write_text(yaml.safe_dump(cfg, allow_unicode=True), encoding="utf-8")
(TMP / "devices.csv").write_text(
    "name,ip,kind,group\nR1,192.0.2.1,router,core\nR2,192.0.2.2,switch,core\n"
    "R3,192.0.2.3,ap,edge\n", encoding="utf-8")

spec = importlib.util.spec_from_file_location("nabd_maint_window_check", ROOT / "nabd.py")
nabd = importlib.util.module_from_spec(spec)
sys.modules["nabd_maint_window_check"] = nabd
spec.loader.exec_module(nabd)
nabd.bootstrap()
nabd.init_db()
nabd.DEVS.update(nabd.load_devices())

api = nabd.app.test_client()


def schedules():
    return api.get("/api/maintenance/schedules").get_json()


def check_scopes():
    assert nabd.maintenance_scope_names("all") == ["R1", "R2", "R3"]
    assert nabd.maintenance_scope_names("group:core") == ["R1", "R2"]
    assert nabd.maintenance_scope_names("kind:ap") == ["R3"]
    assert nabd.maintenance_scope_names("R2") == ["R2"]
    assert nabd.maintenance_scope_names("group:none") == []
    print("OK: scope resolution (device/group/kind/all)")


def check_active_window():
    now = time.time()
    r = api.post("/api/maintenance/windows", json={
        "scope": "group:core", "starts_at": now - 60, "ends_at": now + 3600,
        "reason": "انقطاع كهرباء مخطط"})
    body = r.get_json()
    assert r.status_code == 200 and body["ok"], body
    sid = body["id"]
    assert body["kind"] == "oneoff"
    assert nabd.suppressed("R1") and nabd.suppressed("R2"), "لم تُفعّل صيانة القسم"
    assert not nabd.suppressed("R3"), "R3 خارج النطاق"
    rows = nabd.db_exec("SELECT name, started, ended, schedule_id FROM maintenance_log "
                        "WHERE schedule_id=?", (sid,))
    assert {r[0] for r in rows} == {"R1", "R2"}, rows
    assert all(r[3] == sid for r in rows), rows
    assert nabd.maintenance_seconds("R1", now - 120, now) > 0, "SLA لم يستبعد النافذة"
    items = schedules()["schedules"]
    assert len(items) == 1, items
    item = items[0]
    assert item["kind"] == "oneoff" and item["status"] == "active", item
    assert item["device_count"] == 2, item
    assert item["scope_label"].startswith("القسم"), item
    assert item["reason"] == "انقطاع كهرباء مخطط", item
    return sid


def check_overlap_merge():
    now = time.time()
    nabd.db_exec("INSERT INTO maintenance_log(name, started, ended) VALUES (?,?,?)",
                 ("R3", now - 300, now + 300))
    nabd.db_exec("INSERT INTO maintenance_log(name, started, ended) VALUES (?,?,?)",
                 ("R3", now - 100, now + 600))
    windows = nabd.maintenance_windows("R3", now - 1000, now + 1000)
    assert len(windows) == 1, windows
    assert abs((windows[0][1] - windows[0][0]) - 900) < 1, windows
    print("OK: overlapping maintenance windows merged")


def check_kind_window():
    now = time.time()
    r = api.post("/api/maintenance/windows", json={
        "scope": "kind:ap", "starts_at": now - 10, "ends_at": now + 600})
    assert r.status_code == 200 and r.get_json()["ok"], r.get_json()
    assert nabd.suppressed("R3"), "نطاق النوع لم يفعّل R3"
    print("OK: kind scope window")


def check_upcoming_window():
    now = time.time()
    r = api.post("/api/maintenance/windows", json={
        "scope": "R2", "starts_at": now + 3600, "ends_at": now + 7200})
    body = r.get_json()
    assert r.status_code == 200 and body["ok"], body
    item = [s for s in schedules()["schedules"] if s["id"] == body["id"]][0]
    assert item["status"] == "upcoming", item
    assert abs(item["next_start"] - body["starts_at"]) < 1, item
    # R2 مشغول بنافذة القسم النشطة، لذا نتحقق فقط من عدم وجود سجل لهذه النافذة
    rows = nabd.db_exec("SELECT COUNT(*) FROM maintenance_log WHERE schedule_id=?",
                        (body["id"],))
    assert rows[0][0] == 0, rows
    print("OK: upcoming window not applied early")


def check_validation():
    now = time.time()
    assert api.post("/api/maintenance/windows", json={}).status_code == 400
    assert api.post("/api/maintenance/windows", json={
        "scope": "R1", "starts_at": now}).status_code == 400
    assert api.post("/api/maintenance/windows", json={
        "scope": "R1", "starts_at": now + 100, "ends_at": now + 50}).status_code == 400
    assert api.post("/api/maintenance/windows", json={
        "scope": "R1", "starts_at": now,
        "ends_at": now + 61 * 86400}).status_code == 400
    print("OK: one-off window validation")


def check_cancel(sid):
    now = time.time()
    r = api.delete(f"/api/maintenance/schedules/{sid}")
    body = r.get_json()
    assert r.status_code == 200 and body["ok"], body
    assert "R1" in body["affected"] and "R2" in body["affected"], body
    assert not nabd.suppressed("R1"), "R1 بقي في الصيانة بعد الإلغاء"
    assert not nabd.suppressed("R2"), "R2 بقي في الصيانة بعد الإلغاء"
    rows = nabd.db_exec("SELECT ended FROM maintenance_log WHERE schedule_id=?", (sid,))
    assert rows and all(r[0] <= now + 1 for r in rows), rows
    ids = {s["id"] for s in schedules()["schedules"]}
    assert sid not in ids, ids
    print("OK: cancelling a window trims the log and recomputes state")


def check_cancel_keeps_manual():
    now = time.time()
    r = api.post("/api/maintenance/windows", json={
        "scope": "group:core", "starts_at": now - 10, "ends_at": now + 3600})
    sid = r.get_json()["id"]
    api.post("/api/devices/R1/maintenance", json={"minutes": 120})
    assert nabd.suppressed("R1") and nabd.suppressed("R2")
    api.delete(f"/api/maintenance/schedules/{sid}")
    assert nabd.suppressed("R1"), "الصيانة اليدوية يجب أن تبقى بعد إلغاء الجدولة"
    assert not nabd.suppressed("R2"), "R2 كان تابعاً للجدولة فقط"
    api.post("/api/devices/R1/maintenance", json={"minutes": 0})
    print("OK: cancelling a schedule preserves manual maintenance")


def check_weekly_cancel():
    from datetime import datetime
    now = time.time()
    # عزل الاختبار: إزالة أي نوافذ سابقة وإنهاء سجلات R3 النشطة
    for s in schedules()["schedules"]:
        api.delete(f"/api/maintenance/schedules/{s['id']}")
    nabd.db_exec("UPDATE maintenance_log SET ended=? WHERE name=? AND ended>?",
                 (now, "R3", now))
    nabd.recompute_maintenance("R3")
    nabd.MAINT_SCHED_DONE.clear()
    assert not nabd.suppressed("R3"), "تعذر عزل R3 قبل اختبار الجدولة الأسبوعية"
    dt = datetime.fromtimestamp(now)
    start_min = max(0, dt.hour * 60 + dt.minute - 1)
    r = api.post("/api/maintenance/schedules", json={
        "scope": "R3", "weekday": dt.weekday(), "start": f"{start_min // 60:02d}:{start_min % 60:02d}",
        "duration_min": 10})
    assert r.status_code == 200 and r.get_json()["ok"], r.get_json()
    sid = [s for s in schedules()["schedules"] if s["scope"] == "R3"][0]["id"]
    nabd.MAINT_SCHED_DONE.clear()
    nabd.apply_maintenance_schedules(now)
    assert nabd.suppressed("R3"), "الجدولة الأسبوعية لم تُفعّل"
    rows = nabd.db_exec("SELECT schedule_id FROM maintenance_log WHERE name='R3' "
                        "ORDER BY id DESC LIMIT 1")
    assert rows and rows[0][0] == sid, rows
    api.delete(f"/api/maintenance/schedules/{sid}")
    assert not nabd.suppressed("R3"), "إلغاء الجدولة الأسبوعية لم يُنهِ النافذة"
    print("OK: weekly schedule cancellation trims its log")


if __name__ == "__main__":
    check_scopes()
    sid = check_active_window()
    check_overlap_merge()
    check_kind_window()
    check_upcoming_window()
    check_validation()
    check_cancel(sid)
    check_cancel_keeps_manual()
    check_weekly_cancel()
    print("ALL MAINTENANCE WINDOW CHECKS PASSED")
