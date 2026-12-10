#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""اختبار استمرارية حالة التنبيهات (``alert_state``) عبر إعادة التشغيل.

يستخدم قاعدة SQLite حقيقية ويتحقق من أن جهازاً سقط ثم عاد يعطي
``just_recovered=True`` حتى لو أُنشئ FailureTracker جديد بعد السقوط.
"""
import pathlib
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from backend.core.alerts import FailureTracker  # noqa: E402
from db import TABLE_COLUMNS, Database  # noqa: E402

UPSERT = ("INSERT OR REPLACE INTO alert_state"
          "(name,state,failures,changed_at,updated_at) VALUES(?,?,?,?,?)")


def make_db(base):
    db = Database(str(base), {"driver": "sqlite", "sqlite_path": "alert.db"})
    db.init_schema()
    return db


def check_schema(base):
    db = make_db(base)
    cols = {r[1]: r[2] for r in db.query("PRAGMA table_info(alert_state)")}
    assert set(cols) == {"name", "state", "failures", "changed_at", "updated_at"}, cols
    assert cols["name"].upper() == "TEXT"
    assert cols["failures"].upper() == "INTEGER"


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
    assert tracker.record("R4", True).just_recovered


def check_migration_columns():
    assert TABLE_COLUMNS["alert_state"] == [
        "name", "state", "failures", "changed_at", "updated_at"]


def check_postgres_translation(base):
    db = Database(str(base), {"driver": "postgres"})
    sql, args = db._translate(UPSERT, ("R1", "down", 2, 1.0, 2.0))
    assert "alert_state" in sql
    assert "ON CONFLICT (name) DO UPDATE SET state=EXCLUDED.state" in sql
    assert "failures=EXCLUDED.failures" in sql
    assert "?" not in sql and "%s" in sql
    assert args == ("R1", "down", 2, 1.0, 2.0)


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
        check_postgres_translation(base)
    print("OK")


if __name__ == "__main__":
    main()
