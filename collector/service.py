# -*- coding: utf-8 -*-
"""خدمة فحص تعمل في موضوع مستقل عن واجهة الويب."""

from __future__ import annotations

import asyncio
import logging
import threading
import time
from collections.abc import Callable
from typing import List

from .publisher import ResultPublisher
from .scheduler import ProbeScheduler, ScheduledTarget

TargetProvider = Callable[[], List[ScheduledTarget]]


class CollectorService:
    """يدير دورة فحص دورية في thread مستقل مع حلقة asyncio خاصة به.

    إذا تعطّلت واجهة الويب تبقي هذه الخدمة تعمل لأنها لا تستورد Flask ولا
    تعتمد على معالجات الطلبات.يمكن لاحقاً نقلها إلى عملية منفصلة بتغيير
    مشغّل واحد فقط.
    """

    def __init__(self, scheduler: ProbeScheduler, targets: TargetProvider,
                 publisher: ResultPublisher, interval: float = 10.0,
                 logger: logging.Logger | None = None) -> None:
        self.scheduler = scheduler
        self.targets = targets
        self.publisher = publisher
        self.interval = max(1.0, float(interval))
        self.log = logger or logging.getLogger("nabd.collector")
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.cycles = 0
        self.last_error = ""

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(
            target=self._run_loop, daemon=True, name="collector-service")
        self._thread.start()

    def stop(self, timeout: float = 5.0) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=timeout)

    def status(self) -> dict:
        publisher_status = {}
        if hasattr(self.publisher, "status"):
            publisher_status = self.publisher.status()

        return {
            "running": bool(self._thread and self._thread.is_alive()),
            "cycles": self.cycles,
            "interval": self.interval,
            "pending": self.publisher.pending(),
            "dropped": self.publisher.dropped,
            "publisher": publisher_status,
            "last_error": self.last_error,
        }

    def _run_loop(self) -> None:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        try:
            while not self._stop.is_set():
                started = time.monotonic()
                try:
                    targets = self.targets()
                    results = loop.run_until_complete(self.scheduler.run_async(targets))
                    self.publisher.publish_many(results)
                    self.publisher.drain()
                    self.cycles += 1
                    self.last_error = ""
                except Exception as exc:
                    self.last_error = str(exc)[:300]
                    self.log.exception("دورة الفحص المستقلة فشلت")
                wait = max(0.1, self.interval - (time.monotonic() - started))
                self._stop.wait(wait)
        finally:
            loop.close()
