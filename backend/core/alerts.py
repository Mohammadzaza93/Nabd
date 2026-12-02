# -*- coding: utf-8 -*-
"""كاشف تغيّر الحالة مع عتبة فشل متتالي لمنع Alert Flapping."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict


@dataclass(slots=True)
class Transition:
    """ما الذي يجب إرساله بعد فحص واحد."""

    state: str
    just_failed: bool = False
    just_recovered: bool = False
    consecutive_failures: int = 0


class FailureTracker:
    """يقرر متى يصبح الجهاز down ومتى يعود up.

    الفشل الأول لا يُعلن؛ يجب أن تتكرر الفحوصات الفاشلة `threshold` مرات
    متتالية. أي نجاح يُعيد العدّاد إلى الصفر فوراً.
    """

    def __init__(self, threshold: int = 3) -> None:
        self.threshold = max(1, int(threshold))
        self._states: Dict[str, str] = {}
        self._failures: Dict[str, int] = {}

    def record(self, name: str, ok: bool) -> Transition:
        previous = self._states.get(name, "unknown")
        failures = self._failures.get(name, 0)

        if ok:
            failures = 0
            state = "up"
        else:
            failures += 1
            state = "down" if failures >= self.threshold else previous or "unknown"

        self._failures[name] = failures
        self._states[name] = state

        return Transition(
            state=state,
            just_failed=state == "down" and previous != "down",
            just_recovered=state == "up" and previous == "down",
            consecutive_failures=failures,
        )

    def failures(self, name: str) -> int:
        return self._failures.get(name, 0)

    def forget(self, name: str) -> None:
        self._failures.pop(name, None)
        self._states.pop(name, None)
