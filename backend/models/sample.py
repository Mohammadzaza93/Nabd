# -*- coding: utf-8 -*-
"""صف قياس زمني واحد بنفس ترتيب جدول samples في نبض."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Tuple


@dataclass(slots=True)
class ProbeSample:
    ts: float
    name: str
    rtt: float | None = None
    cpu: float | None = None
    mem: float | None = None
    in_bps: float | None = None
    out_bps: float | None = None
    ports_up: int | None = None
    ports_total: int | None = None

    def as_row(self) -> Tuple[object, ...]:
        return (self.ts, self.name, self.rtt, self.cpu, self.mem,
                self.in_bps, self.out_bps, self.ports_up, self.ports_total)
