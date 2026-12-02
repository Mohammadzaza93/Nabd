# -*- coding: utf-8 -*-
"""نقطة وصول مستقرة إلى HTML اللوحة الحالية."""

from __future__ import annotations


def dashboard_html() -> str:
    """يعيد صفحة اللوحة كما تُقدَّم اليوم من nabd.py.

    الاستيراد داخل الدالة حتى لا تنشأ حلقة استيراد مع التطبيق الرئيسي.
    """
    import nabd  # pylint: disable=import-outside-toplevel

    return nabd.PAGE
