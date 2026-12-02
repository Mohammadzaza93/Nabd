# -*- coding: utf-8 -*-
"""قناة Results داخلية تفصل الفحص عن التخزين والتنبيهات."""

from __future__ import annotations

import queue
from collections.abc import Callable, Iterable
from typing import List, Tuple

from .probes.base import ProbeResult

Subscriber = Callable[[str, ProbeResult], None]


class ResultPublisher:
    """يستقبل نتائج الفحص ويوزّعها على المشتركين دون معرفة من هم.

    الطابور محدود حتى لا ينمو الذاكرة إذا تعطّل مستهلك ما. الفشل في التسليم
    يُسجّل ولا يُسقط باقي النتائج.
    """

    def __init__(self, maxsize: int = 2048) -> None:
        self._queue: "queue.Queue[Tuple[str, ProbeResult]]" = queue.Queue(maxsize=maxsize)
        self._subscribers: List[Subscriber] = []
        self.dropped = 0

    def subscribe(self, callback: Subscriber) -> None:
        if callback not in self._subscribers:
            self._subscribers.append(callback)

    def publish(self, name: str, result: ProbeResult) -> bool:
        try:
            self._queue.put_nowait((name, result))
            return True
        except queue.Full:
            self.dropped += 1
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
                except Exception:
                    # مستهلك معطّل لا يوقف المستهلكين الآخرين ولا دورة الفحص
                    continue
        return batch

    def pending(self) -> int:
        return self._queue.qsize()
