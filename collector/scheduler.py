# -*- coding: utf-8 -*-
"""جدولة الفحوصات المتوازية بـ semaphore ومهلة لكل فحص."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Sequence, Tuple

from .probes.base import BaseProbe, ProbeResult


@dataclass(slots=True)
class ScheduledTarget:
    """جهاز أو URL مع خيارات خاصة به."""

    name: str
    address: str
    options: Dict[str, Any]

    @classmethod
    def of(cls, name: str, address: str, **options: Any) -> "ScheduledTarget":
        return cls(name=name, address=str(address), options=options)


class ProbeScheduler:
    """ينفّذ مئات الفحوصات بالتوازي دون إغراق النظام أو تعليقه."""

    def __init__(self, probe: BaseProbe, max_workers: int = 100,
                 timeout: float | None = None) -> None:
        self.probe = probe
        self.max_workers = max(1, min(int(max_workers), 512))
        self.timeout = float(timeout or probe.timeout)

    async def run_async(self, targets: Sequence[ScheduledTarget]) -> List[Tuple[str, ProbeResult]]:
        semaphore = asyncio.Semaphore(self.max_workers)

        async def run_one(target: ScheduledTarget) -> Tuple[str, ProbeResult]:
            async with semaphore:
                try:
                    result = await asyncio.wait_for(
                        self.probe.probe(target.address, **target.options),
                        timeout=self.timeout,
                    )
                except asyncio.TimeoutError:
                    result = ProbeResult.failure(
                        target.address, f"انتهت مهلة الفحص بعد {self.timeout:.1f}ث")
                except Exception as exc:
                    result = ProbeResult.failure(target.address, str(exc))
                return target.name, result

        return list(await asyncio.gather(*(run_one(t) for t in targets)))

    def run(self, targets: Iterable[ScheduledTarget]) -> List[Tuple[str, ProbeResult]]:
        """واجهة متزامنة للمتصلين الحاليين (الدورة القديمة في nabd.py)."""
        materialized = list(targets)
        if not materialized:
            return []
        return asyncio.run(self.run_async(materialized))


def as_targets(pairs: Iterable[Tuple[str, str]], **options: Any) -> List[ScheduledTarget]:
    """يحوّل (name, ip) إلى جدولة جاهزة مع خيارات مشتركة."""
    return [ScheduledTarget.of(name, address, **options) for name, address in pairs]
