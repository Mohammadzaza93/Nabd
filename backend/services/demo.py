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


DEMO_COOKIE = "nabd_demo"

# حالات عيّنة ثابتة لعرض الديمو داخل الموقع (منعزل عن البيانات الحقيقية)
_DEMO_STATES = {
    "الراوتر الرئيسي": ("up", 1.2),
    "سيرفر الملفات": ("up", 0.8),
    "سويتش الطابق الأول": ("up", 2.1),
    "نقطة وصول الاستقبال": ("up", 4.6),
    "كاميرا المدخل": ("up", 3.3),
    "كاميرا المستودع": ("down", None),
    "طابعة الإدارة": ("up", 6.9),
    "رابط الإنترنت الاحتياطي": ("up", 18.4),
}


def demo_state_devices(now):
    """Payloads ببنفس بنية /api/status لكن ببيانات عيّنة ثابتة."""
    devices = []
    for sample in DEMO_DEVICES:
        eff, rtt = _DEMO_STATES.get(sample["name"], ("up", 2.0))
        devices.append({
            "name": sample["name"], "ip": sample["ip"],
            "kind": sample["kind"], "group": sample.get("group", ""),
            "parent": sample.get("parent", ""), "parent_port": "",
            "agent": "", "mac": "", "eff": eff, "rtt": rtt,
            "since": now - 86400, "last_ok": now - 30 if eff == "up" else now - 3600,
            "down_at": now - 3600 if eff == "down" else 0,
            "ports": [], "ports_at": 0, "snmp": {}, "profile": {},
            "limits": {}, "fails": 12 if eff == "down" else 0,
            "has_snmp_community": False, "maint_until": 0,
            "snmp_info": None, "blocked_by": "",
            "reason": "لا يستجيب لفحص Ping" if eff == "down"
                      else "يستجيب بشكل طبيعي",
        })
    return devices


def demo_state_events(now):
    return [
        {"ts": now - 3600, "name": "كاميرا المستودع",
         "ip": "192.0.2.13", "type": "down"},
        {"ts": now - 7200, "name": "نقطة وصول الاستقبال",
         "ip": "192.0.2.11", "type": "up"},
    ]
