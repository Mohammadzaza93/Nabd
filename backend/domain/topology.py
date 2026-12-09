# -*- coding: utf-8 -*-
"""بناء طوبولوجيا الشبكة (domain نقي): عقد آمنة + حواف الأب/الابن."""
from __future__ import annotations

from backend.domain.device import device_view
from backend.domain.sanitize import scrub


def build_topology(devices) -> dict:
    """يبني عقداً آمنة وحواف تبعية، ويحدد الآباء المفقودين (orphans)."""
    devs = devices or {}
    nodes = [device_view(str(k), v or {}) for k, v in sorted(devs.items())]
    by_name = {n["name"] for n in nodes}
    edges = [
        {"from": n["name"], "to": n["parent"], "port": n.get("parent_port") or ""}
        for n in nodes if n.get("parent")
    ]
    return scrub({
        "ok": True,
        "devices_total": len(nodes),
        "nodes": nodes,
        "edges": edges,
        "orphaned_parents": sorted({e["to"] for e in edges if e["to"] not in by_name}),
    })
