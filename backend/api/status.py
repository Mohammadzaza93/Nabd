# -*- coding: utf-8 -*-
"""تحويل حالة الخدمة إلى JSON دون معرفة إطار الويب المستخدم."""


def collector_payload(service, publisher=None) -> dict:
    """يمثل حالة Collector للوحة والـ API."""
    status = service.status() if service else {}
    publisher_status = {}
    if publisher and hasattr(publisher, "status"):
        publisher_status = publisher.status()
    elif isinstance(status.get("publisher"), dict):
        publisher_status = status["publisher"]
    if publisher_status and "publisher" not in status:
        status = {**status, "publisher": publisher_status}
    # سطح الحقول المهمة حتى لو لم تعمل خدمة Collector المستقلة بعد.
    for key in ("pending", "oldest_queue_age", "dropped"):
        if key not in status and key in publisher_status:
            status[key] = publisher_status[key]
    return {
        "ok": True,
        "collector": status,
    }
