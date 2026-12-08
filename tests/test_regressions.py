#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import os
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from backend.storage.retention import RetentionPolicy  # noqa: E402
from backend.storage.time_series import SampleStore  # noqa: E402
from collector.publisher import ResultPublisher  # noqa: E402
from collector.probes.base import ProbeResult  # noqa: E402
from db import Database  # noqa: E402

def test_retention_keeps_critical_sensor_state():
    with tempfile.TemporaryDirectory() as tmp:
        db = Database(tmp, {
            "driver": "sqlite",
            "sqlite_path": os.path.join(tmp, "test.db"),
        })
        db.init_schema()

        now = time.time()
        old = (now - 10 * 86400) // 3600 * 3600 + 600

        db.executemany(
            "INSERT INTO sensor_samples "
            "(ts, name, sensor, value, state) VALUES (?,?,?,?,?)",
            [
                (old, "sw1", "temp", 30.0, "ok"),
                (old + 60, "sw1", "temp", 90.0, "critical"),
                (old + 120, "sw1", "temp", 70.0, "warning"),
            ],
        )

        report = RetentionPolicy(detailed_days=7, hourly_days=90).compact(db, now=now)
        assert report.sensor_hours_compacted == 1

        rows = db.query("SELECT state, samples FROM sensor_samples_hourly")
        assert rows == [("critical", 3)], rows

def test_retention_delete_counts_are_real_numbers():
    with tempfile.TemporaryDirectory() as tmp:
        db = Database(tmp, {
            "driver": "sqlite",
            "sqlite_path": os.path.join(tmp, "test.db"),
        })
        db.init_schema()
        store = SampleStore(db)

        now = time.time()
        old = now - 10 * 86400

        store.append_rows([
            (old, "r1", 1, 1, 1, 1, 1, 1, 1),
            (old + 10, "r1", 2, 2, 2, 2, 2, 1, 1),
        ])

        report = RetentionPolicy(detailed_days=7, hourly_days=90).compact(db, now=now)
        assert isinstance(report.raw_deleted, int)
        assert report.raw_deleted == 2

def test_publisher_counts_and_logs_subscriber_errors():
    publisher = ResultPublisher(maxsize=4)
    seen = []

    def ok(name, result):
        seen.append(name)

    def bad(name, result):
        raise RuntimeError("consumer exploded")

    publisher.subscribe(ok)
    publisher.subscribe(bad)

    publisher.publish("a", ProbeResult("a", "up"))
    publisher.drain()

    assert seen == ["a"]
    assert publisher.subscriber_errors == 1
    assert "consumer exploded" in publisher.last_error
    assert publisher.status()["subscriber_errors"] == 1

def main():
    test_retention_keeps_critical_sensor_state()
    test_retention_delete_counts_are_real_numbers()
    test_publisher_counts_and_logs_subscriber_errors()
    print("OK: regressions")

if __name__ == "__main__":
    main()
