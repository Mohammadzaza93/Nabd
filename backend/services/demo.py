# -*- coding: utf-8 -*-
"""وضع العرض التجريبي: أجهزة عيّنة تُزرع عند NABD_DEMO=1 ولا توجد أجهزة.

العناوين من نطاق TEST-NET (192.0.2.0/24) غير القابل للتوجيه، عدا جهازين
على localhost ليظهرا بحالة «يعمل». لا يُزرع شيء إذا وُجدت أجهزة أصلاً.
"""
from __future__ import annotations

DEMO_DEVICES = [
    {"name": "الراوتر الرئيسي", "ip": "127.0.0.1", "kind": "router",
     "group": "الشبكة"},
    {"name": "سيرفر الملفات", "ip": "127.0.0.2", "kind": "server",
     "parent": "الراوتر الرئيسي", "group": "الخوادم"},
    {"name": "سويتش الطابق الأول", "ip": "192.0.2.10", "kind": "switch",
     "parent": "الراوتر الرئيسي", "group": "الشبكة"},
    {"name": "نقطة وصول الاستقبال", "ip": "192.0.2.11", "kind": "ap",
     "parent": "سويتش الطابق الأول", "group": "الواي فاي"},
    {"name": "كاميرا المدخل", "ip": "192.0.2.12", "kind": "camera",
     "parent": "سويتش الطابق الأول", "group": "الكاميرات"},
    {"name": "كاميرا المستودع", "ip": "192.0.2.13", "kind": "camera",
     "parent": "سويتش الطابق الأول", "group": "الكاميرات"},
    {"name": "طابعة الإدارة", "ip": "192.0.2.14", "kind": "device",
     "parent": "سويتش الطابق الأول", "group": "المكتب"},
    {"name": "رابط الإنترنت الاحتياطي", "ip": "192.0.2.1", "kind": "internet",
     "group": "الشبكة"},
]


def seed_demo(add_device, existing_names) -> int:
    """Seed sample devices when the inventory is empty. Returns count."""
    if existing_names:
        return 0
    added = 0
    for device in DEMO_DEVICES:
        try:
            add_device(dict(device))
            added += 1
        except Exception:
            pass
    return added
