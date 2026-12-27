# -*- coding: utf-8 -*-
"""تحقق من فهارس الاستعلامات الزمنية في SQLite."""

from db import Database


EXPECTED_INDEXES = {
    "idx_events_ts",
    "idx_events_etype_ts",
    "idx_events_name_ts",
    "idx_samples_name_ts",
    "idx_samples_ts",
    "idx_sample_hourly_name_ts",
    "idx_sample_hourly_ts",
    "idx_sensor_name_ts",
    "idx_sensor_samples_ts",
    "idx_sensor_hourly_name_ts",
    "idx_sensor_hourly_ts",
}


def test_time_series_and_event_indexes_are_created_once(tmp_path):
    db = Database(str(tmp_path), {"driver": "sqlite", "sqlite_path": "indexes.db"})
    db.init_schema()
    db.init_schema()

    rows = db.query(
        "SELECT name FROM sqlite_master WHERE type='index' AND name IS NOT NULL"
    )
    indexes = {row[0] for row in rows}
    assert EXPECTED_INDEXES <= indexes

    for table, column in (("events", "ts"), ("samples", "ts"), ("sensor_samples", "ts")):
        plan = db.query(f"EXPLAIN QUERY PLAN SELECT * FROM {table} WHERE {column} >= ?", (0,))
        assert plan and any("USING INDEX" in str(row[-1]) or "USING COVERING INDEX" in str(row[-1]) for row in plan)
