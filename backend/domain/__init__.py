# -*- coding: utf-8 -*-
"""الطبقة النقية (domain) — منطق أعمال بلا Flask/DB/SNMP/شبكة.

تُستورد هنا أدوات تنقية البيانات الحساسة وبناء عرض الجهاز والطوبولوجيا،
ليعتمد عليها `backend.application` دون تكرار. لا تستورد هذه الحزمة أي شيء من
`nabd` أو Flask أو قاعدة البيانات أو مكتبات الشبكة.
"""
from backend.domain.device import device_view, name_of
from backend.domain.sanitize import SENSITIVE_KEYS, is_sensitive, scrub
from backend.domain.topology import build_topology

__all__ = [
    "SENSITIVE_KEYS",
    "build_topology",
    "device_view",
    "is_sensitive",
    "name_of",
    "scrub",
]
