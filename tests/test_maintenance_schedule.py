#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""اختبار نوافذ الصيانة الأسبوعية المتكررة في بيئة معزولة."""
import importlib.util
import os
import pathlib
import sys
import tempfile
import time
from datetime import datetime

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
TMP = pathlib.Path(tempfile.mkdtemp(prefix="nabd-sched-"))
os.environ["NABD_HOME"] = str(TMP)
sys.path.insert(0, str(ROOT))

cfg = yaml.safe_load((ROOT / "config.example.yaml").read_text(encoding="utf-8"))
cfg["database"] = {"driver": "sqlite", "sqlite_path": "a.db",
                   "backup": {"dir": "backups", "enabled": False}}
cfg["snmp"]["enabled"] = False
cfg["metrics"]["enabled"] = False
cfg["dashboard"]["password"] = ""
(TMP / "config.yaml").write_text(yaml.safe_dump(cfg, allow_unicode=True), encoding="utf-8")
(TMP / "devices.csv").write_text(
    "name,ip,kind,group\nR1,192.0.2.1,router,core\nR2,192.0.2.2,switch,core\n",
    encoding="utf-8")

spec = importlib.util.spec_from_file_location("nabd_sched_check", ROOT / "nabd.py")
nabd = importlib.util.module_from_spec(spec)
sys.modules["nabd_sched_check"] = nabd
spec.loader.exec_module(nabd)
nabd.bootstrap()
nabd.init_db()
nabd.DEVS.update(nabd.load_devices())

now = time.time()
dt = datetime.fromtimestamp(now)
start_min = max(0, dt.hour * 60 + dt.minute - 1)
dur = 10

# نافذة جهاز واحد
nabd.db_exec("INSERT INTO maintenance_schedule(scope, weekday, start_min, duration_min, enabled) "
             "VALUES (?,?,?,?,1)", ("R1", dt.weekday(), start_min, dur))
applied = nabd.apply_maintenance_schedules(now)
assert applied == 1, applied
assert nabd.maintenance_until("R1") > now, "R1 لم تُفعّل له الصيانة"
assert nabd.suppressed("R1"), "R1 يجب أن تُكتم تنبيهاته"
rows = nabd.db_exec("SELECT name, started, ended FROM maintenance_log WHERE name='R1'")
assert rows and rows[0][2] > now, rows
print("OK: single-device schedule applied:", rows[0])

# إعادة الاستدعاء في نفس النافذة لا يضاعف السجل
nabd.apply_maintenance_schedules(now + 5)
rows2 = nabd.db_exec("SELECT COUNT(*) FROM maintenance_log WHERE name='R1'")
assert rows2[0][0] == 1, rows2
print("OK: idempotent within window")

# نافذة مجموعة
nabd.db_exec("INSERT INTO maintenance_schedule(scope, weekday, start_min, duration_min, enabled) "
             "VALUES (?,?,?,?,1)", ("group:core", dt.weekday(), start_min, dur))
applied = nabd.apply_maintenance_schedules(now + 10)
assert applied == 1, applied   # R1 سبق تفعيلها للنافذة نفسها؟ لا: نافذة مختلفة لكن R1 لها until أبعد/مساوٍ
assert nabd.suppressed("R2"), "R2 يجب أن يدخل الصيانة عبر مجموعته"
print("OK: group schedule applied to R2")

# يوم مختلف لا يُفعّل شيئاً
other = (dt.weekday() + 1) % 7
nabd.db_exec("UPDATE maintenance_schedule SET weekday=?", (other,))
nabd.MAINT_SCHED_DONE.clear()
old_until = nabd.maintenance_until("R2")
applied = nabd.apply_maintenance_schedules(now + 20)
assert applied == 0, applied
assert nabd.maintenance_until("R2") == old_until
print("OK: other weekday is ignored")
print("ALL SCHEDULE CHECKS PASSED")