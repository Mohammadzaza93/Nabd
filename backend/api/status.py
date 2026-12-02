# -*- coding: utf-8 -*-
"""تحويل حالة الخدمة إلى JSON دون معرفة إطار الويب المستخدم."""


def collector_payload(service) -> dict:
    """يمثل حالة Collector للوحة والـ API."""
    status = service.status() if service else {}
    return {
        "ok": True,
        "collector": status,
    }
