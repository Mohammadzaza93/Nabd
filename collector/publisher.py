# -*- coding: utf-8 -*-
"""قناة Results داخلية تفصل الفحص عن التخزين والتنبيهات."""

from __future__ import annotations

import logging
import queue
import time
from collections.abc import Callable, Iterable
from typing import List, Tuple

from .probes.base import ProbeResult

Subscriber = Callable[[str, ProbeResult], None]

class ResultPublisher:
    """يوزع نتائج الفحص على المشتركين مع عزل أخطاء كل مستهلك."""

    def __init__(self, maxsize: int = 2048,
                 logger: logging.Logger | None = None) -> None:
        self._queue: "queue.Queue[Tuple[str, ProbeResult]]" = queue.Queue(maxsize=maxsize)
        self._subscribers: List[Subscriber] = []
        self.log = logger or logging.getLogger("nabd.publisher")
        self.dropped = 0
        self.subscriber_errors = 0
        self.last_error = ""
        self.last_error_at = 0.0

    def subscribe(self, callback: Subscriber) -> None:
        if callback not in self._subscribers:
            self._subscribers.append(callback)

    def publish(self, name: str, result: ProbeResult) -> bool:
        try:
            self._queue.put_nowait((name, result))
            return True
        except queue.Full:
            self.dropped += 1
            self.log.warning("Result queue full; dropped result for %s", name)
            return False

    def publish_many(self, results: Iterable[Tuple[str, ProbeResult]]) -> int:
        return sum(1 for name, result in results if self.publish(name, result))

    def drain(self, limit: int = 4096) -> List[Tuple[str, ProbeResult]]:
        batch: List[Tuple[str, ProbeResult]] = []

        while len(batch) < limit:
            try:
                batch.append(self._queue.get_nowait())
            except queue.Empty:
                break

        for name, result in batch:
            for callback in tuple(self._subscribers):
                try:
                    callback(name, result)
                except Exception as exc:
                    self.subscriber_errors += 1
                    self.last_error = str(exc)[:300]
                    self.last_error_at = time.time()
                    self.log.exception(
                        "Result subscriber failed for %s: %r",
                        name,
                        callback,
                    )

        return batch

    def pending(self) -> int:
        return self._queue.qsize()

    def status(self) -> dict:
        return {
            "pending": self.pending(),
            "dropped": self.dropped,
            "subscriber_errors": self.subscriber_errors,
            "last_error": self.last_error,
            "last_error_at": self.last_error_at,
            "subscribers": len(self._subscribers),
        }
