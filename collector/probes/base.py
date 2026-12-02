# -*- coding: utf-8 -*-
"""العقد والمخرجات الموحّدة لكل فحوصاتCollector."""

from __future__ import annotations

import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Dict


@dataclass(slots=True)
class ProbeResult:
    """نتيجة فحص واحدة بصيغة ثابتة بغض النظر عن البروتوكول.

    status: "up" | "down" | "error"
    latency_ms: زمن الاستجابة أو None عند الفشل.
    metrics: قياسات إضافية خاصة بالبروتوكول (معدل البتات، حالة المنفذ...).
    """

    target: str
    status: str
    latency_ms: float | None = None
    metrics: Dict[str, Any] = field(default_factory=dict)
    error: str = ""
    checked_at: float = field(default_factory=time.time)

    @property
    def ok(self) -> bool:
        return self.status == "up" and not self.error

    @classmethod
    def failure(cls, target: str, error: str = "") -> "ProbeResult":
        return cls(target=target, status="down" if not error else "error", error=error[:300])


class BaseProbe(ABC):
    """واجهة استراتيجية الفحص. لا تعرف الواجهة ولا قاعدة البيانات."""

    name = "base"

    def __init__(self, timeout: float = 3.0) -> None:
        self.timeout = max(0.2, float(timeout))

    @abstractmethod
    async def probe(self, target: str, **options: Any) -> ProbeResult:
        """ينفّذ فحصاً واحداً خلال مهلة محددة ويعيد ProbeResult."""

    def __repr__(self) -> str:  # pragma: no cover - للتشخيص فقط
        return f"<{type(self).__name__} timeout={self.timeout}>"
