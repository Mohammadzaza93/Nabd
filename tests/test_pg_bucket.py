#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""اختبار PostgreSQL حقيقي: تجميع الساعات يجب أن يستخدم FLOOR لا CAST.

يتحقق أن 10:10 و10:50 (نسبياً لبداية الساعة) يقعان في نفس الحاوية 10:00،
وأن ترجمة `CAST(ts / ? AS INTEGER) * ?` في db.py تعمل على PostgreSQL.
"""
import os
import sys
import time

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

DRIVER = os.environ.get("NABD_TEST_DB_DRIVER", "").strip().lower()
PG_AVAILABLE = DRIVER in ("postgres", "postgresql", "pg")


@pytest.mark.skipif(not PG_AVAILABLE, reason="set NABD_TEST_DB_DRIVER=postgres to run this PostgreSQL-only test")
def test_pg_bucket_hourly_uses_floor():
    import yaml  # noqa: E402
    from backend.storage.retention import RetentionPolicy  # noqa: E402
    from db import Database  # noqa: E402

    cfg_path = os.path.join(ROOT, "config.yaml")
    if not os.path.exists(cfg_path):
        cfg_path = os.path.join(ROOT, "config.example.yaml")
    with open(cfg_path, encoding="utf-8") as f:
        cfg = yaml.safe_load(f) or {}

    db_cfg = dict(cfg.get("database") or {})
    db_cfg["driver"] = "postgres"

    db = Database(ROOT, db_cfg)
    db.init_schema()
    st = db.status()
    assert st["connected"], st.get("error")
    assert st["driver"] == "postgres", st
    print("driver:", st["driver"], "connected:", st["connected"], st["version"])

    name = "PG-BUCKET-%d" % int(time.time() * 1000)
    now = time.time()
    # بداية ساعة قديمة (10 أيام) حتى تقع داخل نافذة الضغط
    base = int((now - 10 * 86400) // 3600 * 3600)
    ts_1010 = base + 10 * 60
    ts_1050 = base + 50 * 60
    assert (ts_1010 - base) // 60 == 10
    assert (ts_1050 - base) // 60 == 50

    try:
        db.executemany(
            "INSERT INTO samples "
            "(ts, name, rtt, cpu, mem, in_bps, out_bps, ports_up, ports_total) "
            "VALUES (?,?,?,?,?,?,?,?,?)",
            [
                (ts_1010, name, 1.0, 10.0, 10.0, 100.0, 100.0, 1, 2),
                (ts_1050, name, 3.0, 20.0, 20.0, 200.0, 200.0, 2, 2),
            ],
        )

        report = RetentionPolicy(detailed_days=7, hourly_days=90).compact(db, now=now)
        assert report.hours_compacted >= 1, report

        rows = db.query("SELECT ts, samples FROM sample_hourly WHERE name = ?", (name,))
        print("hourly bucket rows:", rows)
        assert len(rows) == 1, rows
        assert int(rows[0][0]) == base, (rows, base)
        assert int(rows[0][1]) == 2, rows

        left = db.query("SELECT COUNT(*) FROM samples WHERE name = ?", (name,))
        assert int(left[0][0]) == 0, left
    finally:
        db.execute("DELETE FROM sample_hourly WHERE name = ?", (name,))
        db.execute("DELETE FROM samples WHERE name = ?", (name,))

    print("OK: postgres hourly bucket uses FLOOR (10:10 + 10:50 -> 10:00)")
