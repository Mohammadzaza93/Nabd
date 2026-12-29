#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""اختبار استمرارية حالة التنبيهات (``alert_state``) عبر إعادة التشغيل.

يستخدم قاعدة SQLite حقيقية ويتحقق من أن جهازاً سقط ثم عاد يعطي
``just_recovered=True`` حتى لو أُنشئ FailureTracker جديد بعد السقوط.
"""
import os
import pathlib
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from backend.core.alerts import FailureTracker  # noqa: E402
from db import TABLE_COLUMNS, Database  # noqa: E402

# kept name for clarity: validates Database.upsert() PG path


def db_driver():
    return os.environ.get("NABD_TEST_DB_DRIVER", "sqlite").strip().lower() or "sqlite"


def make_db(base):
    driver = db_driver()
    cfg = {"driver": driver, "sqlite_path": str(base / "alert.db")}
    db = Database(str(base), cfg)
    db.init_schema()
    return db


def check_schema(base):
    db = make_db(base)
    if db_driver() == "sqlite":
        cols = {r[1]: r[2] for r in db.query("PRAGMA table_info(alert_state)")}
        assert set(cols) == {"name", "state", "failures", "changed_at", "updated_at",
                      "successes", "down_at"}, cols
        assert cols["name"].upper() == "TEXT"
        assert cols["failures"].upper() == "INTEGER"
    else:
        rows = db.query(
            "SELECT column_name, data_type FROM information_schema.columns "
            "WHERE table_name='alert_state'")
        cols = {r[0]: str(r[1]).lower() for r in rows}
        assert set(cols) == {"name", "state", "failures", "changed_at", "updated_at",
                      "successes", "down_at"}, cols
        assert "text" in cols["name"] or "char" in cols["name"]
        assert "int" in cols["failures"]


def check_restart_recovery(base):
    db = make_db(base)
    first = FailureTracker(threshold=2, database=db)
    assert first.record("R1", False).state == "unknown"
    down = first.record("R1", False)
    assert down.state == "down" and down.just_failed
    rows = db.query("SELECT state, failures, changed_at, updated_at "
                    "FROM alert_state WHERE name=?", ("R1",))
    assert rows and rows[0][0] == "down" and rows[0][1] == 2
    assert rows[0][2] > 0 and rows[0][3] >= rows[0][2]

    # إعادة تشغيل: كائن جديد يقرأ من نفس القاعدة
    second = FailureTracker(threshold=2, database=db)
    # العودة تحتاج نجاحين متتاليين (منع التذبذب)
    assert second.record("R1", True).state == "down"
    recovered = second.record("R1", True)
    assert recovered.state == "up" and recovered.just_recovered
    assert second.failures("R1") == 0


def check_counter_restart(base):
    db = make_db(base)
    one = FailureTracker(threshold=3, database=db)
    assert one.record("R2", False).consecutive_failures == 1
    two = FailureTracker(threshold=3, database=db)
    assert two.record("R2", False).consecutive_failures == 2
    three = FailureTracker(threshold=3, database=db)
    down = three.record("R2", False)
    assert down.consecutive_failures == 3 and down.just_failed


def check_forget(base):
    db = make_db(base)
    tracker = FailureTracker(threshold=2, database=db)
    tracker.record("R3", False)
    tracker.record("R3", False)
    tracker.forget("R3")
    assert db.query("SELECT name FROM alert_state WHERE name=?", ("R3",)) == []
    after = FailureTracker(threshold=2, database=db)
    assert after.record("R3", True).just_recovered is False


def check_without_database():
    tracker = FailureTracker(threshold=2)
    assert tracker.record("R4", False).state == "unknown"
    assert tracker.record("R4", False).state == "down"
    assert tracker.record("R4", True).state == "down"
    assert tracker.record("R4", True).just_recovered


def check_migration_columns():
    assert TABLE_COLUMNS["alert_state"] == [
        "name", "state", "failures", "changed_at", "updated_at",
        "successes", "down_at"]


class FlakyDB:
    """DB تفشل أول قراءة ثم تعيد صفاً قديماً (محاكاة تعافي القاعدة)."""

    def __init__(self, rows):
        self.rows = rows
        self.fail_reads = 1
        self.saved = []

    def query(self, _sql, _args=()):
        if self.fail_reads > 0:
            self.fail_reads -= 1
            raise RuntimeError("db down")
        return list(self.rows)

    def execute(self, sql, args=()):
        self.saved.append((sql, args))
        return 1


def check_load_does_not_override_newer_memory():
    # القاعدة كانت متوقفة: سُجّل سقوط في الذاكرة.
    db = FlakyDB(rows=[("R9", "up", 0, 1.0)])
    tracker = FailureTracker(threshold=2, database=db)
    assert tracker.record("R9", False).state == "unknown"
    down = tracker.record("R9", False)
    assert down.state == "down" and down.just_failed

    # تعافت القاعدة وأعادت حالة قديمة "up"؛ يجب ألا تمحو السقوط الحالي.
    assert tracker.record("R9", True).state == "down"
    recovered = tracker.record("R9", True)
    assert recovered.state == "up"
    assert recovered.just_recovered is True
    assert tracker.failures("R9") == 0


def check_load_fills_only_missing_names():
    db = FlakyDB(rows=[("old", "down", 3, 5.0)])
    tracker = FailureTracker(threshold=2, database=db)
    tracker.seed("live", state="down", failures=2, changed_at=99.0)
    # seed() حاولت التحميل وفشلت (FlakyDB تفشل أول قراءة)؛ ما زالت غير محمّلة.
    assert tracker.status()["loaded"] is False
    # القراءة التالية تنجح وتملأ الأسماء المفقودة فقط.
    assert tracker.failures("old") == 3
    assert tracker.status()["loaded"] is True
    live = tracker.snapshot("live")
    assert live["state"] == "down"
    assert live["failures"] == 2
    assert live["changed_at"] == 99.0
    assert tracker.snapshot("old")["state"] == "down"


class CountingDB:
    def __init__(self):
        self.rows = []
        self.executes = []

    def query(self, _sql, _args=()):
        return list(self.rows)

    def execute(self, sql, args=()):
        self.executes.append((sql, args))
        return 1


def check_no_write_when_unchanged():
    db = CountingDB()
    tracker = FailureTracker(threshold=3, database=db)
    for _ in range(5):
        tracker.record("Rup", True)
    # أول فحص فقط يكتب (انتقال unknown->up)، والباقي بلا تغيير.
    assert len(db.executes) == 1
    tracker.record("Rup", False)   # failure 1
    tracker.record("Rup", False)   # failure 2
    tracker.record("Rup", False)   # failure 3 -> down
    assert len(db.executes) == 4    # +3 تغييرات في العداد/الحالة
    for _ in range(5):
        tracker.record("Rup", False)  # لا يزال down، والعداد ثابت عند 3
    assert len(db.executes) == 4


def check_save_error_status():
    class BadDB:
        def query(self, _sql, _args=()):
            return []

        def execute(self, _sql, _args=()):
            raise RuntimeError("disk full")

    tracker = FailureTracker(threshold=2, database=BadDB())
    tracker.record("Rx", False)
    st = tracker.status()
    assert st["save_errors"] == 1
    assert "disk full" in st["last_save_error"]


def check_postgres_translation(base):
    db = Database(str(base), {"driver": "postgres"})
    captured = {}

    def fake_execute(self, sql, args=()):
        captured["sql"], captured["args"] = self._translate(sql, args)
        return 1

    db.execute = fake_execute.__get__(db, Database)
    db.upsert("alert_state",
              {"name": "R1", "state": "down", "failures": 2,
               "changed_at": 1.0, "updated_at": 2.0},
              conflict="name")
    sql = captured["sql"]
    assert "INSERT INTO alert_state" in sql
    assert "ON CONFLICT" in sql.upper()
    assert "DO UPDATE" in sql.upper()
    assert "%s" in sql and "?" not in sql
    assert captured["args"] == ("R1", "down", 2, 1.0, 2.0)


# ---------------------------------------------------------------- pytest
def test_schema_has_alert_state(tmp_path):
    check_schema(tmp_path)


def test_state_survives_restart_and_recovers(tmp_path):
    check_restart_recovery(tmp_path)


def test_failure_counter_survives_restart(tmp_path):
    check_counter_restart(tmp_path)


def test_forget_removes_row(tmp_path):
    check_forget(tmp_path)


def test_without_database_still_works():
    check_without_database()


def test_migration_columns():
    check_migration_columns()


def test_load_does_not_override_newer_memory():
    check_load_does_not_override_newer_memory()


def test_load_fills_only_missing_names():
    check_load_fills_only_missing_names()


def test_no_write_when_unchanged():
    check_no_write_when_unchanged()


def test_save_error_status():
    check_save_error_status()


def test_postgres_upsert_translation(tmp_path):
    check_postgres_translation(tmp_path)


def main():
    with tempfile.TemporaryDirectory(prefix="nabd-alert-state-") as tmp:
        base = pathlib.Path(tmp)
        check_schema(base)
        check_restart_recovery(base)
        check_counter_restart(base)
        check_forget(base)
        check_without_database()
        check_migration_columns()
        check_load_does_not_override_newer_memory()
        check_load_fills_only_missing_names()
        check_no_write_when_unchanged()
        check_save_error_status()
        check_postgres_translation(base)
    print("OK")


if __name__ == "__main__":
    main()
