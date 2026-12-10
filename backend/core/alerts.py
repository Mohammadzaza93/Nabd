# -*- coding: utf-8 -*-
"""كاشف تغيّر الحالة مع عتبة فشل متتالي لمنع Alert Flapping.

الحالة تُحفظ في جدول ``alert_state`` إن مُرّرت قاعدة بيانات، حتى لا يعود كل
جهاز إلى ``unknown`` بعد إعادة تشغيل نبض.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass
from typing import Any, Dict, Optional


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

    إن مُرّرت ``database`` (كائن فيه ``query``/``execute``) تُقرأ الحالة منها
    عند أول استعمال وتُحفظ بعد كل فحص، وتُحذف عند ``forget``. تعذّر قاعدة
    البيانات لا يوقف المراقبة: يعمل الكاشف في الذاكرة ويُعيد المحاولة لاحقاً.
    """

    def __init__(self, threshold: int = 3, database: Optional[Any] = None) -> None:
        self.threshold = max(1, int(threshold))
        self._database = database
        self._lock = threading.RLock()
        self._loaded = False
        self._states: Dict[str, str] = {}
        self._failures: Dict[str, int] = {}
        self._changed: Dict[str, float] = {}

    # ------------------------------------------------------------ الحفظ
    def _load(self) -> None:
        """يقرأ الحالة المخزّنة مرة واحدة (يعيد المحاولة إن فشلت القاعدة)."""
        if self._loaded or self._database is None:
            return
        try:
            rows = self._database.query(
                "SELECT name, state, failures, changed_at FROM alert_state")
        except Exception:
            return
        for row in rows or []:
            try:
                name, state, failures, changed_at = row[0], row[1], row[2], row[3]
            except (TypeError, IndexError):
                continue
            if not name:
                continue
            name = str(name)
            # الذاكرة أحدث من القاعدة: لا نكتب فوق حالة سُجّلت أثناء تعذّر DB.
            self._states.setdefault(name, str(state or "unknown"))
            self._failures.setdefault(name, max(0, int(failures or 0)))
            self._changed.setdefault(name, float(changed_at or 0.0))
        self._loaded = True

    def _save(self, name: str, state: str, failures: int,
              changed_at: float, updated_at: float) -> None:
        if self._database is None:
            return
        try:
            self._database.execute(
                "INSERT OR REPLACE INTO alert_state"
                "(name,state,failures,changed_at,updated_at) VALUES(?,?,?,?,?)",
                (name, state, int(failures), float(changed_at), float(updated_at)))
        except Exception:
            # لا نُسقط دورة المراقبة بسبب تعذّر الحفظ المؤقت.
            pass

    # ------------------------------------------------------------ الواجهة
    def record(self, name: str, ok: bool) -> Transition:
        name = str(name)
        with self._lock:
            self._load()
            previous = self._states.get(name, "unknown")
            failures = self._failures.get(name, 0)

            if ok:
                failures = 0
                state = "up"
            else:
                failures += 1
                state = "down" if failures >= self.threshold else previous or "unknown"

            now = time.time()
            changed_at = self._changed.get(name) or now
            if state != previous:
                changed_at = now
            self._failures[name] = failures
            self._states[name] = state
            self._changed[name] = changed_at
            self._save(name, state, failures, changed_at, now)

            return Transition(
                state=state,
                just_failed=state == "down" and previous != "down",
                just_recovered=state == "up" and previous == "down",
                consecutive_failures=failures,
            )

    def failures(self, name: str) -> int:
        name = str(name)
        with self._lock:
            self._load()
            return self._failures.get(name, 0)

    def forget(self, name: str) -> None:
        name = str(name)
        with self._lock:
            self._load()
            self._failures.pop(name, None)
            self._states.pop(name, None)
            self._changed.pop(name, None)
            if self._database is not None:
                try:
                    self._database.execute(
                        "DELETE FROM alert_state WHERE name=?", (name,))
                except Exception:
                    pass
