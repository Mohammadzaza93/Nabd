# -*- coding: utf-8 -*-
"""Four read-only application use cases (Clean Modular bootstrap).

No Flask, no DB, no SNMP, no RouterOS, no Email. Dependencies are injected.
Outputs are sanitized enough not to expose secrets. Business logic stays here,
not in routes. Exactly four use cases in this module.
"""
from __future__ import annotations

from typing import Any, Callable, Dict, List

DeviceSnapshot = Callable[[], Dict[str, dict]]
AlertSnapshot = Callable[[], List[dict]]

_SENSITIVE_KEYS = {
    "password", "pass", "secret", "token", "api_key", "apikey",
    "snmp_community", "community", "mfa_secret", "auth_password",
    "priv_password", "private_key", "authorization", "cookie", "session",
}


def _sensitive(key: str) -> bool:
    k = str(key or "").lower()
    return k in _SENSITIVE_KEYS or any(word in k for word in ("password", "secret", "token", "community", "private_key"))


def _scrub(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {str(k): _scrub(v) for k, v in obj.items() if not _sensitive(str(k))}
    if isinstance(obj, list):
        return [_scrub(v) for v in obj]
    return obj


def _name_of(name: str, dev: dict) -> str:
    return str(dev.get("name") or name)


def _device_view(name: str, dev: dict) -> dict:
    return {
        "name": _name_of(name, dev),
        "ip": str(dev.get("ip") or ""),
        "kind": str(dev.get("kind") or ""),
        "status": str(dev.get("eff") or dev.get("status") or "unknown"),
        "raw": str(dev.get("raw") or "unknown"),
        "group": str(dev.get("group") or ""),
        "parent": str(dev.get("parent") or ""),
        "parent_port": str(dev.get("parent_port") or ""),
        "since": dev.get("since"),
        "last_ok": dev.get("last_ok"),
        "rtt": dev.get("rtt"),
    }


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
            if wanted in (str(key), _name_of(str(key), d)):
                return {"ok": True, "device": _device_view(str(key), d)}
        return {"ok": False, "error": "الجهاز غير موجود."}


class GetNetworkTopology:
    """Return safe network topology: sanitized nodes + parent edges."""

    def __init__(self, devices: DeviceSnapshot):
        self._devices = devices

    def execute(self) -> dict:
        devs = self._devices() or {}
        nodes = [_device_view(str(k), v or {}) for k, v in sorted(devs.items())]
        by_name = {n["name"] for n in nodes}
        edges = [
            {"from": n["name"], "to": n["parent"], "port": n.get("parent_port") or ""}
            for n in nodes if n.get("parent")
        ]
        return _scrub({
            "ok": True,
            "devices_total": len(nodes),
            "nodes": nodes,
            "edges": edges,
            "orphaned_parents": sorted({e["to"] for e in edges if e["to"] not in by_name}),
        })


class ListActiveAlerts:
    """Return currently active alerts (sanitized); no acknowledge/write."""

    def __init__(self, alerts: AlertSnapshot):
        self._alerts = alerts

    def execute(self) -> dict:
        items = [_scrub(dict(a)) for a in (self._alerts() or [])]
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
            if wanted in (str(k), _name_of(str(k), d)):
                key = str(k)
                break
        if not key:
            return {"ok": False, "error": "الجهاز غير موجود."}

        result = self._diagnose(key, devs, last_snmp=None, tcp_open=None, parent_snmp=None)
        out = {"ok": True, "name": key, "diagnosis": result}
        if event_limit:
            # No DB access here; event_limit reserved for router-side recent event retrieval.
            out["event_limit"] = max(1, min(50, int(event_limit)))
        return _scrub(out)