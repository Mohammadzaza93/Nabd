# -*- coding: utf-8 -*-
"""واجهة اللوحة العربية.

الصفحة حالياً قالب واحد داخل nabd.py؛ هذا المجلد يوفّر واجهة مستقرة
لاستخراجها تمهيداً لتقسيمها إلى مكوّنات دون تغيير الـ routes.
"""

from .dashboard import dashboard_html

__all__ = ["dashboard_html"]
