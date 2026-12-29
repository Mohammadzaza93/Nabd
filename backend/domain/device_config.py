# -*- coding: utf-8 -*-
"""تحويل والتحقق من إعدادات الأجهزة، بلا اعتماد على Flask أو قاعدة البيانات."""
from __future__ import annotations

import json
import re
import time
from collections.abc import Callable
from typing import Any

_SENSOR_NAME_BAD = frozenset('<>"\'&`=')


def _dev_num(row: dict[str, Any], key: str, default: float | None = 0.0) -> float | None:
    try:
        value = float(str(row.get(key) or "").strip())
        return value if value == value and abs(value) != float("inf") else default
    except (TypeError, ValueError):
        return default


def parse_sensors(value: Any, strict: bool = False, *, log: Callable[[str], None] | None = None) -> list[dict[str, Any]]:
    """Parse and validate custom SNMP sensors from JSON or a list."""
    logger = log or (lambda _message: None)

    def bad(message: str) -> list[dict[str, Any]]:
        if strict:
            raise ValueError(message)
        logger("تنبيه: " + message + " — تم تجاهل المستشعرات غير الصالحة")
        return []

    def skip(message: str) -> None:
        if strict:
            raise ValueError(message)
        logger("تنبيه: " + message + " — تم تجاهل هذا المستشعر")

    if isinstance(value, list):
        raw = value
    else:
        text = str(value or "").strip()
        if not text:
            return []
        try:
            raw = json.loads(text)
        except (TypeError, ValueError):
            return bad("تعذّر قراءة مستشعرات SNMP (JSON غير صالح)")
    if not isinstance(raw, list):
        return bad("مستشعرات SNMP يجب أن تكون قائمة")
    if len(raw) > 16:
        skip("عدد المستشعرات يتجاوز 16 — سيُحتفظ بالستة عشر الأولى")

    def number(item: dict[str, Any], key: str, default: float = 0.0) -> float:
        value = item.get(key, default)
        if value is None or str(value).strip() == "":
            return default
        try:
            parsed = float(value)
        except (TypeError, ValueError):
            skip(f"قيمة غير صالحة في «{key}» للمستشعر: {value}")
            return default
        return parsed if parsed == parsed and abs(parsed) != float("inf") else default

    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for index, item in enumerate(raw[:16], 1):
        if not isinstance(item, dict):
            skip(f"المستشعر رقم {index} غير صالح")
            continue
        oid = str(item.get("oid") or "").strip().strip(".")
        if not re.fullmatch(r"\d+(?:\.\d+){2,}", oid):
            skip(f"OID غير صالح في المستشعر رقم {index}: {oid or 'فارغ'}")
            continue
        name = str(item.get("name") or "").strip()[:40]
        if not name:
            skip(f"اسم المستشعر رقم {index} فارغ")
            continue
        if any(ch in _SENSOR_NAME_BAD for ch in name) or any(ord(ch) < 32 for ch in name):
            skip(f"اسم المستشعر رقم {index} يحتوي رموز HTML أو تحكم غير مسموحة")
            continue
        if name.lower() in seen:
            skip(f"اسم المستشعر «{name}» مكرر")
            continue
        seen.add(name.lower())
        out.append({
            "oid": oid,
            "name": name,
            "unit": str(item.get("unit") or "").strip()[:12],
            "warn": number(item, "warn"),
            "crit": number(item, "crit"),
            "scale": number(item, "scale", 1.0) or 1.0,
            "low": bool(item.get("low", False)),
        })
    return out


def dev_settings(row: dict[str, Any], *, parse_sensors_fn: Callable[..., list] = parse_sensors) -> dict[str, Any]:
    """Return per-device thresholds; empty values use global settings."""
    def integer(key: str) -> int | None:
        value = _dev_num(row, key, None)
        return None if value is None else int(value)

    return {
        "cpu_warn": integer("cpu_warn"),
        "mem_warn": integer("mem_warn"),
        "rtt_warn": _dev_num(row, "rtt_warn", None),
        "sfp_rx_min": _dev_num(row, "sfp_rx_min", None),
        "sensors": parse_sensors_fn(row.get("sensors")),
    }


def make_dev(
    row: dict[str, Any],
    *,
    parse_sensors_fn: Callable[..., list] = parse_sensors,
    now: float | None = None,
) -> dict[str, Any]:
    """Build the in-memory device state from a normalized CSV row."""
    return {
        "name": row["name"],
        "ip": row["ip"],
        "kind": (row.get("kind") or "device").strip() or "device",
        "parent": (row.get("parent") or "").strip(),
        "parent_port": (row.get("parent_port") or "").strip(),
        "agent": (row.get("agent") or "").strip(),
        "mac": (row.get("mac") or "").strip().lower(),
        "site": (row.get("site") or "").strip(),
        "location": (row.get("location") or "").strip(),
        "gps": (row.get("gps") or "").strip(),
        "provider": (row.get("provider") or "").strip(),
        "model": (row.get("model") or "").strip(),
        "peer": (row.get("peer") or "").strip(),
        "band": (row.get("band") or "").strip(),
        "group": (row.get("group") or "عام").strip() or "عام",
        "fails": 0,
        "raw": "unknown",
        "eff": "unknown",
        "since": time.time() if now is None else now,
        "down_at": None,
        "alerted": False, "down_suppressed": False, "up_pending": False,
        "rtt": None,
        "last_ok": None,
        "ports": [],
        "ports_at": None,
        "snmp": (row.get("snmp") or "").strip().lower(),
        "snmp_community": (row.get("snmp_community") or "").strip(),
        "profile": (row.get("profile") or "auto").strip().lower() or "auto",
        "limits": dev_settings(row, parse_sensors_fn=parse_sensors_fn),
    }
