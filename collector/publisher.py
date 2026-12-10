# -*- coding: utf-8 -*-
"""قناة Results داخلية تفصل الفحص عن التخزين والتنبيهات.

``publish``/``publish_many`` تضع النتائج في الطابور وتعود فوراً. عند تشغيل
``start()`` يعالجها worker مستقل في خيط منفصل، فلا يؤخّر التخزين أو webhook
دورة الفحص التالية. ``drain()`` تبقى متاحة للاستخدام اليدوي والاختبارات.
"""

from __future__ import annotations

import logging
import queue
import threading
import time
from collections.abc import Callable, Iterable
from typing import List, Tuple

from .probes.base import ProbeResult

Subscriber = Callable[[str, ProbeResult], None]
QueueItem = Tuple[float, str, ProbeResult]      # (enqueued_at, name, result)

class ResultPublisher:
    """يوزع نتائج الفحص على المشتركين مع عزل أخطاء كل مستهلك.

    Worker اختياري: لا يبدأ تلقائياً حتى لا تتصادم الاختبارات مع ``drain()``.
    استدعِ ``start()`` مرة واحدة في الإنتاج.
    """

    def __init__(self, maxsize: int = 2048,
                 logger: logging.Logger | None = None,
                 poll_interval: float = 0.25) -> None:
        self._queue: "queue.Queue[QueueItem]" = queue.Queue(maxsize=maxsize)
        self._subscribers: List[Subscriber] = []
        self.log = logger or logging.getLogger("nabd.publisher")
        self.poll_interval = max(0.05, float(poll_interval))
        self.max_batch = 4096
        self.dropped = 0
        self.subscriber_errors = 0
        self.processed = 0
        self.batches = 0
        self.last_error = ""
        self.last_error_at = 0.0
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._lifecycle = threading.Lock()
        self._deliver_lock = threading.Lock()

    # ---------------------------------------------------------- المشتركون
    def subscribe(self, callback: Subscriber) -> None:
        if callback not in self._subscribers:
            self._subscribers.append(callback)

    # ---------------------------------------------------------- الطابور
    def publish(self, name: str, result: ProbeResult) -> bool:
        try:
            self._queue.put_nowait((time.monotonic(), name, result))
            return True
        except queue.Full:
            self.dropped += 1
            self.log.warning("Result queue full; dropped result for %s", name)
            return False

    def publish_many(self, results: Iterable[Tuple[str, ProbeResult]]) -> int:
        return sum(1 for name, result in results if self.publish(name, result))

    def _take(self, limit: int) -> List[QueueItem]:
        batch: List[QueueItem] = []
        while len(batch) < limit:
            try:
                batch.append(self._queue.get_nowait())
            except queue.Empty:
                break
        return batch

    # ---------------------------------------------------------- المعالجة
    def _deliver(self, items: List[QueueItem]) -> List[Tuple[str, ProbeResult]]:
        delivered: List[Tuple[str, ProbeResult]] = []
        for _enqueued_at, name, result in items:
            delivered.append((name, result))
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
        self.processed += len(items)
        if items:
            self.batches += 1
        return delivered

    def drain(self, limit: int | None = 4096) -> List[Tuple[str, ProbeResult]]:
        """يعالج ما في الطابور الآن (للاستخدام اليدوي/الاختبارات)."""
        with self._deliver_lock:
            return self._deliver(
                self._take(self.max_batch if limit is None else limit))

    # ---------------------------------------------------------- Worker
    def start(self) -> bool:
        """يشغّل معالجة خلفية. يعيد True إذا بدأ الآن، False إن كان يعمل."""
        with self._lifecycle:
            if self._thread and self._thread.is_alive():
                return False
            self._stop.clear()
            self._thread = threading.Thread(
                target=self._run, daemon=True, name="result-publisher")
            self._thread.start()
            return True

    def stop(self, timeout: float = 5.0, flush: bool = True) -> bool:
        """يوقف الـ worker. يعيد True إذا توقف خلال المهلة.

        عند التوقف الناجح يفرّغ ما بقي في الطابور حتى لا تضيع آخر النتائج.
        """
        self._stop.set()
        thread = self._thread
        if thread:
            thread.join(timeout=timeout)
        stopped = not (thread and thread.is_alive())
        if stopped and flush:
            # worker قد يكون أخذ دفعة ثم خرج؛ نفرّغ المتبقي بشكل متزامن.
            for _ in range(100000):
                if not self.pending():
                    break
                self.drain()
            else:
                self.log.warning("Result queue not empty after stop flush")
        return stopped

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                item = self._queue.get(timeout=self.poll_interval)
            except queue.Empty:
                continue
            batch = [item] + self._take(self.max_batch - 1)
            try:
                with self._deliver_lock:
                    self._deliver(batch)
            except Exception as exc:        # حماية الخيط من أي خطأ غير متوقع
                self.last_error = str(exc)[:300]
                self.last_error_at = time.time()
                self.log.exception("Result publisher worker failed")

    @property
    def worker_running(self) -> bool:
        return bool(self._thread and self._thread.is_alive())

    # ---------------------------------------------------------- القياس
    def pending(self) -> int:
        return self._queue.qsize()

    def oldest_queue_age(self) -> float:
        """عمر أقدم نتيجة ما زالت في الطابور بالثواني (0 إن كان فارغاً)."""
        with self._queue.mutex:
            if not self._queue.queue:
                return 0.0
            enqueued_at = self._queue.queue[0][0]
        return max(0.0, time.monotonic() - enqueued_at)

    def status(self) -> dict:
        return {
            "pending": self.pending(),
            "oldest_queue_age": round(self.oldest_queue_age(), 3),
            "dropped": self.dropped,
            "processed": self.processed,
            "batches": self.batches,
            "subscriber_errors": self.subscriber_errors,
            "last_error": self.last_error,
            "last_error_at": self.last_error_at,
            "subscribers": len(self._subscribers),
            "worker_running": self.worker_running,
        }
