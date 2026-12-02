# -*- coding: utf-8 -*-
"""نموذج جهاز مُجرّد يستخدمه الجدول والمخزن دون الاعتماد على CSV أو Flask."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict


@dataclass(slots=True)
class DeviceTarget:
    name: str
    address: str
    probe: str = "ping"
    group: str = ""
    parent: str = ""
    interval_seconds: float = 0.0
    options: Dict[str, object] = field(default_factory=dict)

    @property
    def probe_options(self) -> Dict[str, object]:
        return dict(self.options)
