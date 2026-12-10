#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""اختبار معالجة النتائج في worker مستقل وعدم حجب دورة الفحص."""
import pathlib
import sys
import threading
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from collector.publisher import ResultPublisher  # noqa: E402
from collector.probes.base import ProbeResult  # noqa: E402
from collector.service import CollectorService  # noqa: E402


def wait_for(predicate, timeout=3.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.01)
    return False


def check_worker_delivers_in_background():
    publisher = ResultPublisher(poll_interval=0.05)
    seen = []
    release = threading.Event()

    def slow(_name, _result):
        release.wait(2)
        seen.append(_name)

    publisher.subscribe(slow)
    assert publisher.start() is True
    assert publisher.start() is False       # idempotent
    try:
        started = time.monotonic()
        assert publisher.publish_many([("a", ProbeResult("a", "up"))]) == 1
        publish_elapsed = time.monotonic() - started
        assert publish_elapsed < 0.1, publish_elapsed
        assert publisher.worker_running
        release.set()
        assert wait_for(lambda: len(seen) == 1)
        assert wait_for(lambda: publisher.status()["processed"] == 1)
        status = publisher.status()
        assert status["pending"] == 0 and status["oldest_queue_age"] == 0.0
        assert status["worker_running"] is True
    finally:
        release.set()
        assert publisher.stop(timeout=2)


def check_oldest_queue_age():
    publisher = ResultPublisher(maxsize=4)
    publisher.publish("a", ProbeResult("a", "up"))
    time.sleep(0.06)
    status = publisher.status()
    assert status["pending"] == 1
    assert status["oldest_queue_age"] >= 0.04, status
    batch = publisher.drain()
    assert [name for name, _ in batch] == ["a"]
    assert publisher.status()["pending"] == 0
    assert publisher.oldest_queue_age() == 0.0


def check_worker_isolates_errors():
    publisher = ResultPublisher(poll_interval=0.05)
    seen = []

    def bad(_name, _result):
        raise RuntimeError("subscriber exploded")

    publisher.subscribe(bad)
    publisher.subscribe(lambda name, _result: seen.append(name))
    publisher.start()
    try:
        publisher.publish("b", ProbeResult("b", "up"))
        assert wait_for(lambda: seen == ["b"])
        assert wait_for(lambda: publisher.status()["processed"] == 1)
        status = publisher.status()
        assert status["subscriber_errors"] == 1
        assert "subscriber exploded" in status["last_error"]
        assert status["worker_running"] is True
    finally:
        assert publisher.stop(timeout=2)


class FakeScheduler:
    async def run_async(self, _targets):
        return [("a", ProbeResult("a", "up"))]


class FakePublisher:
    def __init__(self):
        self.started = False
        self.stopped = False
        self.batches = []
        self.dropped = 0

    def start(self):
        self.started = True

    def stop(self, timeout=5.0):
        self.stopped = True

    def publish_many(self, results):
        self.batches.append(list(results))
        return len(results)

    def drain(self, *args, **kwargs):
        raise AssertionError("drain() must not run inside the probe cycle")

    def pending(self):
        return 0

    def status(self):
        return {"pending": 0, "oldest_queue_age": 0.0}


def check_service_does_not_drain():
    publisher = FakePublisher()
    service = CollectorService(
        FakeScheduler(), lambda: [], publisher, interval=1.0)
    service.start()
    try:
        assert publisher.started
        assert wait_for(lambda: service.cycles >= 1, timeout=3)
    finally:
        service.stop(timeout=2)
    assert publisher.stopped
    assert publisher.batches and len(publisher.batches[0]) == 1


# ---------------------------------------------------------------- pytest
def test_worker_delivers_in_background():
    check_worker_delivers_in_background()


def test_oldest_queue_age():
    check_oldest_queue_age()


def test_worker_isolates_errors():
    check_worker_isolates_errors()


def test_service_does_not_drain():
    check_service_does_not_drain()


def main():
    check_worker_delivers_in_background()
    check_oldest_queue_age()
    check_worker_isolates_errors()
    check_service_does_not_drain()
    print("OK")


if __name__ == "__main__":
    main()
