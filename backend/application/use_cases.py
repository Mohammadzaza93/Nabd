# -*- coding: utf-8 -*-
"""Four read-only application use cases (Clean Modular bootstrap).

No Flask, no DB, no SNMP, no RouterOS, no Email. Dependencies are injected.
Outputs are sanitized enough not to expose secrets. Business logic stays here,
not in routes. Exactly four use cases in this module.

المنطق النقي (عرض الجهاز، الطوبولوجيا، التنقية) انتقل إلى `backend.domain`
ليبقى هذا الملف تنسيقاً رفيعاً فوقه.
"""
from __future__ import annotations

from typing import Callable, Dict, List

from backend.domain.device import device_view, name_of
from backend.domain.sanitize import scrub
from backend.domain.topology import build_topology

DeviceSnapshot = Callable[[], Dict[str, dict]]
AlertSnapshot = Callable[[], List[dict]]


class GetDeviceStatus:
    """Return one known device's safe status; `ok=False` if unknown."""

    def __init__(self, devices: DeviceSnapshot):
        self._devices = devices

    def execute(self, name: str) -> dict:
        wanted = str(name or "").strip()
        if not wanted:
            return {"ok": False, "error": "اسم الجهاز مطلوب."}
        devs = self._devices() or {}
        for key, dev in devs.items():
            d = dict(dev or {})
            if wanted in (str(key), name_of(str(key), d)):
                return {"ok": True, "device": device_view(str(key), d)}
        return {"ok": False, "error": "الجهاز غير موجود."}


class GetNetworkTopology:
    """Return safe network topology: sanitized nodes + parent edges."""

    def __init__(self, devices: DeviceSnapshot):
        self._devices = devices

    def execute(self) -> dict:
        return build_topology(self._devices())


class ListActiveAlerts:
    """Return currently active alerts (sanitized); no acknowledge/write."""

    def __init__(self, alerts: AlertSnapshot):
        self._alerts = alerts

    def execute(self) -> dict:
        items = [scrub(dict(a)) for a in (self._alerts() or [])]
        return {"ok": True, "count": len(items), "alerts": items}


class AnalyzeDevice:
    """Run pure `diagnose` for one known device using injected snapshot + pure analyzer.

    Example `diagnose` is backend.core.diagnosis.diagnose.
    """

    def __init__(self, devices: DeviceSnapshot, diagnose: Callable[..., dict]):
        self._devices = devices
        self._diagnose = diagnose

    def execute(self, name: str, *, event_limit: int = 0) -> dict:
        wanted = str(name or "").strip()
        devs = self._devices() or {}
        key = ""
        for k, dev in devs.items():
            d = dict(dev or {})
            if wanted in (str(k), name_of(str(k), d)):
                key = str(k)
                break
        if not key:
            return {"ok": False, "error": "الجهاز غير موجود."}

        result = self._diagnose(key, devs, last_snmp=None, tcp_open=None, parent_snmp=None)
        out = {"ok": True, "name": key, "diagnosis": result}
        if event_limit:
            # No DB access here; event_limit reserved for router-side recent event retrieval.
            out["event_limit"] = max(1, min(50, int(event_limit)))
        return scrub(out)
