# -*- coding: utf-8 -*-
"""تقليص بيانات القياسات: تفاصيل 7 أيام + متوسطات ساعية أقدم."""

from __future__ import annotations

import time
from dataclasses import dataclass

@dataclass(slots=True)
class RetentionReport:
    raw_cutoff: float
    hourly_cutoff: float
    hours_compacted: int = 0
    sensor_hours_compacted: int = 0
    raw_deleted: int = 0
    sensor_raw_deleted: int = 0
    hourly_deleted: int = 0
    sensor_hourly_deleted: int = 0

    @property
    def ok(self) -> bool:
        return True

class RetentionPolicy:
    """سياسة احتفاظ قابلة للحقن والاختبار دون تنبؤات أو Flask."""

    def __init__(self, detailed_days: int = 7, hourly_days: int = 90,
                 bucket_seconds: int = 3600, enabled: bool = True) -> None:
        self.detailed_days = max(1, int(detailed_days))
        self.hourly_days = max(self.detailed_days, int(hourly_days))
        self.bucket = max(60, int(bucket_seconds))
        self.enabled = bool(enabled)

    def compact(self, database, now: float | None = None) -> RetentionReport:
        """يضغط القديم إلى متوسطات ساعية ثم يحذف التفاصيل القديمة."""
        current = float(now or time.time())
        raw_cutoff = current - self.detailed_days * 86400
        hourly_cutoff = current - self.hourly_days * 86400
        report = RetentionReport(raw_cutoff=raw_cutoff, hourly_cutoff=hourly_cutoff)

        if not self.enabled:
            return report

        bucket = self.bucket

        sample_hours = [
            row[0] for row in database.query(
                "SELECT DISTINCT CAST(ts / ? AS INTEGER) * ? AS hour "
                "FROM samples WHERE ts < ? AND ts >= ?",
                (bucket, bucket, raw_cutoff, hourly_cutoff),
            )
        ]

        for hour in sample_hours:
            database.execute("DELETE FROM sample_hourly WHERE ts = ?", (hour,))
            database.query(
                "INSERT INTO sample_hourly "
                "(ts, name, rtt, cpu, mem, in_bps, out_bps, ports_up, ports_total, samples, up_samples) "
                "SELECT CAST(? AS DOUBLE PRECISION), name, AVG(rtt), AVG(cpu), AVG(mem), "
                "AVG(in_bps), AVG(out_bps), AVG(ports_up), AVG(ports_total), COUNT(*), "
                "SUM(CASE WHEN rtt IS NOT NULL THEN 1 ELSE 0 END) "
                "FROM samples WHERE ts < ? AND ts >= ? "
                "AND CAST(ts / ? AS INTEGER) * ? = ? GROUP BY name",
                (hour, raw_cutoff, hourly_cutoff, bucket, bucket, hour),
            )

        report.hours_compacted = len(sample_hours)

        sensor_hours = [
            row[0] for row in database.query(
                "SELECT DISTINCT CAST(ts / ? AS INTEGER) * ? AS hour "
                "FROM sensor_samples WHERE ts < ? AND ts >= ?",
                (bucket, bucket, raw_cutoff, hourly_cutoff),
            )
        ]

        for hour in sensor_hours:
            database.execute("DELETE FROM sensor_samples_hourly WHERE ts = ?", (hour,))
            database.query(
                "INSERT INTO sensor_samples_hourly "
                "(ts, name, sensor, value, state, samples) "
                "SELECT CAST(? AS DOUBLE PRECISION), name, sensor, AVG(value), "
                "CASE MAX("
                "  CASE state "
                "    WHEN 'critical' THEN 2 "
                "    WHEN 'warning' THEN 1 "
                "    ELSE 0 "
                "  END"
                ") "
                "  WHEN 2 THEN 'critical' "
                "  WHEN 1 THEN 'warning' "
                "  ELSE 'ok' "
                "END, "
                "COUNT(*) "
                "FROM sensor_samples "
                "WHERE ts < ? AND ts >= ? "
                "AND CAST(ts / ? AS INTEGER) * ? = ? "
                "GROUP BY name, sensor",
                (hour, raw_cutoff, hourly_cutoff, bucket, bucket, hour),
            )

        report.sensor_hours_compacted = len(sensor_hours)

        report.raw_deleted = database.execute(
            "DELETE FROM samples WHERE ts < ?", (raw_cutoff,)
        )
        report.sensor_raw_deleted = database.execute(
            "DELETE FROM sensor_samples WHERE ts < ?", (raw_cutoff,)
        )
        report.hourly_deleted = database.execute(
            "DELETE FROM sample_hourly WHERE ts < ?", (hourly_cutoff,)
        )
        report.sensor_hourly_deleted = database.execute(
            "DELETE FROM sensor_samples_hourly WHERE ts < ?", (hourly_cutoff,)
        )

        return report
