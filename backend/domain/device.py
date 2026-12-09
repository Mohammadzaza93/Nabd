# -*- coding: utf-8 -*-
"""عرض آمن لبيانات جهاز واحد (domain نقي) بلا اعتماد على Flask/DB."""
from __future__ import annotations


def name_of(name: str, dev: dict) -> str:
    """اسم الجهاز المعروض (اسم الحقل إن وُجد، وإلا مفتاح القاموس)."""
    return str(dev.get("name") or name)


def device_view(name: str, dev: dict) -> dict:
    """يدمج حقول الحالة الآمنة لجهاز واحد في قاموس عرض موحّد."""
    dev = dev or {}
    return {
        "name": name_of(name, dev),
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
