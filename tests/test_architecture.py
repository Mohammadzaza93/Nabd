#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""اختبارات البنية الجديدة: فحص متوازٍ، مهلة، تنبيهات، وتقليص بيانات."""

import asyncio
import os
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from backend.core.alerts import FailureTracker  # noqa: E402
from backend.storage.retention import RetentionPolicy  # noqa: E402
from backend.storage.time_series import SampleStore  # noqa: E402
from collector.probes.base import BaseProbe, ProbeResult  # noqa: E402
from collector.probes.ping import PingProbe  # noqa: E402
from collector.publisher import ResultPublisher  # noqa: E402
from collector.scheduler import ProbeScheduler, ScheduledTarget  # noqa: E402
from db import Database  # noqa: E402


class FakeProbe(BaseProbe):
    name = "fake"

    def __init__(self, delay=0.01, fail=False):
        super().__init__(timeout=0.2)
        self.delay = delay
        self.fail = fail
        self.active = 0
        self.peak = 0

    async def probe(self, target, **options):
        self.active += 1
        self.peak = max(self.peak, self.active)
        await asyncio.sleep(self.delay)
        self.active -= 1
        if self.fail:
            return ProbeResult.failure(target, "فشل مقصود")
        return ProbeResult(target=target, status="up", latency_ms=12.0,
                           metrics={"target": target})


class FakePingProbe(PingProbe):
    """عملية بايثون تحاكي ping، لاختبار الفحص دون الاعتماد على ICMP الحقيقي."""

    SCRIPT = (
        "import sys,time\n"
        "target=sys.argv[1]\n"
        "if target.startswith('slow'):\n"
        "    time.sleep(10)\n"
        "sys.stdout.write('Reply from 127.0.0.1: bytes=32 time=1.2 ms TTL=64\\n')\n"
    )

    def _command(self, target):
        return [sys.executable, "-c", self.SCRIPT, target]


def test_ping_does_not_wait_behind_busy_threadpool():
    """يمنع تكرار خلل: مهلة الفحص تبدأ قبل أن يحصل الجهاز على خيط فحص."""
    limit = min(32, (os.cpu_count() or 1) + 4)
    release = threading.Event()

    def blocker():
        release.wait(timeout=20)

    async def scenario():
        loop = asyncio.get_running_loop()
        blockers = [loop.run_in_executor(None, blocker) for _ in range(limit)]
        try:
            probe = FakePingProbe(timeout=0.5)
            targets = (
                [ScheduledTarget.of(f"fast{i}", f"fast{i}") for i in range(12)]
                + [ScheduledTarget.of(f"slow{i}", f"slow{i}") for i in range(12)]
            )
            results = await ProbeScheduler(
                probe, max_workers=24, timeout=0.5).run_async(targets)
            by_name = {name: result for name, result in results}
            assert all(by_name[f"fast{i}"].ok for i in range(12)), \
                "أجهزة سليمة ظهرت فاشلة بسبب انتظار مسبح الخيوط"
            assert all(not by_name[f"slow{i}"].ok for i in range(12)), by_name
        finally:
            release.set()
            await asyncio.gather(*blockers, return_exceptions=True)

    asyncio.run(scenario())
    print("OK: ping probes run outside the bounded default thread pool")


def test_scheduler_parallelism_and_timeout():
    probe = FakeProbe(delay=0.05)
    targets = [ScheduledTarget.of(f"d{i}", f"10.0.0.{i}") for i in range(12)]
    started = time.monotonic()
    results = ProbeScheduler(probe, max_workers=6, timeout=0.5).run(targets)
    elapsed = time.monotonic() - started
    assert len(results) == 12
    assert all(result.ok for _, result in results)
    # التوازي يُثبت بعدّ الفحوصات المتزامنة فعلياً، لا بزمن حائط قد يتأثر بحمل المُشغّل.
    assert probe.peak == 6, probe.peak
    assert elapsed < 2.0, elapsed

    slow = FakeProbe(delay=2.0)
    started = time.monotonic()
    results = ProbeScheduler(slow, max_workers=2, timeout=0.1).run(targets[:2])
    elapsed = time.monotonic() - started
    assert all(not result.ok for _, result in results)
    assert elapsed < 1.0, elapsed
    print("OK: scheduler runs in parallel and enforces per-probe timeout")


def test_failure_tracker_prevents_flapping():
    tracker = FailureTracker(threshold=3)
    assert tracker.record("router", False).state == "unknown"
    assert not tracker.record("router", False).just_failed
    down = tracker.record("router", False)
    assert down.just_failed and down.state == "down"
    tracker.record("router", False)
    # نجاح واحد لا يكفي للعودة (منع التذبذب)؛ الثاني يؤكدها
    assert tracker.record("router", True).state == "down"
    recovered = tracker.record("router", True)
    assert recovered.just_recovered and recovered.consecutive_failures == 0
    print("OK: three consecutive failures required before down alert")


def test_publisher_isolates_consumers():
    publisher = ResultPublisher(maxsize=4)
    seen = []
    publisher.subscribe(lambda name, result: seen.append(name))
    publisher.subscribe(lambda name, result: (_ for _ in ()).throw(RuntimeError("bad")))
    publisher.publish("a", ProbeResult("a", "up"))
    publisher.publish_many([("b", ProbeResult("b", "up"))])
    batch = publisher.drain()
    assert len(batch) == 2 and seen == ["a", "b"]
    assert publisher.pending() == 0
    print("OK: publisher keeps delivering when one consumer fails")


def test_retention_and_batch_store():
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "retention.db")
        db = Database(tmp, {"driver": "sqlite", "sqlite_path": path})
        db.init_schema()
        store = SampleStore(db)
        now = time.time()
        # بداية ساعة + 10 دقائق، حتى لا تقع العينتان على جانبي حد الساعة صدفة
        old = (now - 10 * 86400) // 3600 * 3600 + 600
        fresh = now - 60
        store.append_rows([
            (old, "sw1", 12.0, 30.0, 40.0, 100.0, 200.0, 5, 6),
            (old + 120, "sw1", 14.0, 32.0, 42.0, 120.0, 220.0, 5, 6),
            (fresh, "sw1", 10.0, 28.0, 38.0, 90.0, 190.0, 6, 6),
        ])
        db.executemany(
            "INSERT INTO sensor_samples VALUES (?,?,?,?,?)",
            [(old, "sw1", "temp", 30.0, "ok"),
             (fresh, "sw1", "temp", 28.0, "ok")],
        )
        report = RetentionPolicy(detailed_days=7, hourly_days=90).compact(db, now=now)
        assert report.hours_compacted >= 1 and report.sensor_hours_compacted >= 1
        hourly = db.query("SELECT name, rtt, samples FROM sample_hourly")
        assert len(hourly) == 1 and hourly[0][0] == "sw1"
        assert abs(hourly[0][1] - 13.0) < 0.01 and hourly[0][2] == 2
        assert len(db.query("SELECT ts FROM samples")) == 1
        assert len(db.query("SELECT ts FROM sensor_samples")) == 1
        assert len(db.query("SELECT ts FROM sensor_samples_hourly")) == 1
        print("OK: raw samples compacted to hourly averages, fresh rows kept")


def main():
    test_ping_does_not_wait_behind_busy_threadpool()
    test_scheduler_parallelism_and_timeout()
    test_failure_tracker_prevents_flapping()
    test_publisher_isolates_consumers()
    test_retention_and_batch_store()
    print("OK: clean architecture")


if __name__ == "__main__":
    main()
