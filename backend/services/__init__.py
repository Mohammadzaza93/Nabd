# -*- coding: utf-8 -*-
"""خدمات نبض المستقلة (2.8).

كل خدمة هنا تُحقن باعتمادياتها صراحةً من طبقة التركيب في ``nabd.py``، ولا تقرأ
الإعدادات ولا تفتح اتصالات ولا تُنشئ خيوطاً وقت الاستيراد.
"""
from __future__ import annotations

from .alerts import AlertService
from .notifications import NotificationService

__all__ = ["AlertService", "NotificationService"]
