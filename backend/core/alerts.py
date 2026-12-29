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
    consecutive_successes: int = 0
    down_at: Optional[float] = None


class FailureTracker:
    """يقرر متى يصبح الجهاز down ومتى يعود up.

    الفشل الأول لا يُعلن؛ يجب أن تتكرر الفحوصات الفاشلة `threshold` مرات
    متتالية. والعودة من السقوط تحتاج `recovery_threshold` نجاحات متتالية
    (افتراضياً نجاحين) حتى لا يولّد جهاز متذبذب أزواج سقوط/عودة متكررة.
    `down_at` هو وقت أول فشل في السلسلة، لا وقت إعلان السقوط.

    إن مُرّرت ``database`` (كائن فيه ``query``/``execute``) تُقرأ الحالة منها
    عند أول استعمال وتُحفظ بعد كل تغيير، وتُحذف عند ``forget``. تعذّر قاعدة
    البيانات لا يوقف المراقبة: يعمل الكاشف في الذاكرة ويُعيد المحاولة لاحقاً.
    """

    def __init__(self, threshold: int = 3, database: Optional[Any] = None,
                 recovery_threshold: int = 2) -> None:
        self.threshold = max(1, int(threshold))
        self.recovery_threshold = max(1, int(recovery_threshold))
        self._database = database
        self._lock = threading.RLock()
        self._loaded = False
        self._states: Dict[str, str] = {}
        self._failures: Dict[str, int] = {}
        self._changed: Dict[str, float] = {}
        self._successes: Dict[str, int] = {}
        self._down_at: Dict[str, Optional[float]] = {}
        self._persisted: Dict[str, tuple] = {}
        self.save_errors = 0
        self.last_save_error = ""
        self.last_save_error_at = 0.0

    # ------------------------------------------------------------ الحفظ
    def _load(self) -> None:
        """يقرأ الحالة المخزّنة مرة واحدة (يعيد المحاولة إن فشلت القاعدة)."""
        if self._loaded or self._database is None:
            return
        try:
            rows = self._database.query(
                "SELECT name, state, failures, changed_at, successes, down_at "
                "FROM alert_state")
        except Exception:
            return
        for row in rows or []:
            try:
                name, state, failures, changed_at = row[0], row[1], row[2], row[3]
                successes = row[4] if len(row) > 4 else 0
                down_at = row[5] if len(row) > 5 else None
            except (TypeError, IndexError):
                continue
            if not name:
                continue
            name = str(name)
            state = str(state or "unknown")
            failures = max(0, int(failures or 0))
            changed_at = float(changed_at or 0.0)
            successes = max(0, int(successes or 0))
            # صفوف قديمة بلا down_at: وقت تغيّر الحالة هو أفضل تقدير متاح.
            down_at = float(down_at) if down_at else (
                changed_at if state == "down" and changed_at else None)
            # الذاكرة أحدث من القاعدة: لا نكتب فوق حالة سُجّلت أثناء تعذّر DB.
            if name not in self._states:
                self._states[name] = state
                self._failures[name] = failures
                self._changed[name] = changed_at
                self._successes[name] = successes
                self._down_at[name] = down_at
                self._persisted[name] = (state, failures, successes, down_at)
            # else: الذاكرة أحدث؛ ستُحفظ عند التغيير التالي/محاولة الحفظ.
        self._loaded = True

    def _save(self, name: str, state: str, failures: int,
              changed_at: float, updated_at: float,
              successes: int = 0, down_at: Optional[float] = None) -> bool:
        if self._database is None:
            return True
        try:
            values = {"name": name, "state": state, "failures": int(failures),
                      "changed_at": float(changed_at), "updated_at": float(updated_at),
                      "successes": int(successes),
                      "down_at": float(down_at) if down_at else None}
            upsert = getattr(self._database, "upsert", None)
            if upsert:
                upsert("alert_state", values, conflict="name")
            else:
                self._database.execute(
                    "INSERT INTO alert_state(name,state,failures,changed_at,updated_at,"
                    "successes,down_at) VALUES(?,?,?,?,?,?,?) "
                    "ON CONFLICT(name) DO UPDATE SET "
                    "state=excluded.state, failures=excluded.failures, "
                    "changed_at=excluded.changed_at, updated_at=excluded.updated_at, "
                    "successes=excluded.successes, down_at=excluded.down_at",
                    (name, state, int(failures), float(changed_at), float(updated_at),
                     int(successes), float(down_at) if down_at else None))
            return True
        except Exception as exc:
            # لا نُسقط دورة المراقبة بسبب تعذّر الحفظ المؤقت.
            self.save_errors += 1
            self.last_save_error = str(exc)[:300]
            self.last_save_error_at = time.time()
            return False

    # ------------------------------------------------------------ الواجهة
    def record(self, name: str, ok: bool, now: Optional[float] = None) -> Transition:
        name = str(name)
        with self._lock:
            self._load()
            previous = self._states.get(name, "unknown")
            failures = self._failures.get(name, 0)
            successes = self._successes.get(name, 0)
            down_at = self._down_at.get(name)
            now = float(time.time() if now is None else now)

            if ok:
                # خارج حالة السقوط لا حاجة لعدّ النجاحات (تجنب كتابات زائدة).
                successes = (min(successes + 1, self.recovery_threshold)
                             if previous == "down" else self.recovery_threshold)
                if previous == "down" and successes < self.recovery_threshold:
                    # عودة معلّقة: نجاح واحد لا يكفي لإعلان العودة.
                    state = "down"
                else:
                    state = "up"
                    failures = 0
                    down_at = None
            else:
                successes = 0
                if down_at is None:
                    down_at = now  # أول فشل في السلسلة
                # نثبّت العداد عند الحد لتجنب كتابة DB مع كل فحص أثناء السقوط.
                failures = min(failures + 1, self.threshold)
                state = "down" if failures >= self.threshold else previous or "unknown"
                if state != "down" and failures == 0:
                    down_at = None

            changed_at = self._changed.get(name) or now
            if state != previous:
                changed_at = now
            self._failures[name] = failures
            self._successes[name] = successes
            self._down_at[name] = down_at
            self._states[name] = state
            self._changed[name] = changed_at

            if self._persisted.get(name) != (state, failures, successes, down_at):
                if self._save(name, state, failures, changed_at, now,
                              successes=successes, down_at=down_at):
                    self._persisted[name] = (state, failures, successes, down_at)

            return Transition(
                state=state,
                just_failed=state == "down" and previous != "down",
                just_recovered=state == "up" and previous == "down",
                consecutive_failures=failures,
                consecutive_successes=successes,
                down_at=down_at,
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
            self._successes.pop(name, None)
            self._down_at.pop(name, None)
            self._persisted.pop(name, None)
            if self._database is not None:
                try:
                    self._database.execute(
                        "DELETE FROM alert_state WHERE name=?", (name,))
                except Exception:
                    pass

    def seed(self, name, state="unknown", failures=0, changed_at=None,
             successes=0, down_at=None):
        """يضبط حالة جهاز في الذاكرة (للاختبارات/الترحيل) دون كتابة DB."""
        name = str(name)
        with self._lock:
            self._load()
            self._states[name] = str(state or "unknown")
            self._failures[name] = max(0, int(failures or 0))
            self._changed[name] = float(time.time() if changed_at is None else changed_at)
            self._successes[name] = max(0, int(successes or 0))
            self._down_at[name] = float(down_at) if down_at else (
                self._changed[name] if self._states[name] == "down" else None)

    def snapshot(self, name=None):
        """يعيد نسخة من الحالة الحالية (للاختبارات/التشخيص)."""
        with self._lock:
            self._load()
            if name is not None:
                name = str(name)
                if name not in self._states:
                    return None
                return {"name": name, "state": self._states[name],
                        "failures": self._failures[name],
                        "successes": self._successes.get(name, 0),
                        "down_at": self._down_at.get(name),
                        "changed_at": self._changed[name]}
            return {n: {"state": self._states[n], "failures": self._failures[n],
                        "successes": self._successes.get(n, 0),
                        "down_at": self._down_at.get(n),
                        "changed_at": self._changed[n]} for n in self._states}

    def status(self) -> dict:
        with self._lock:
            return {
                "loaded": self._loaded,
                "tracked": len(self._states),
                "save_errors": self.save_errors,
                "last_save_error": self.last_save_error,
                "last_save_error_at": self.last_save_error_at,
            }
