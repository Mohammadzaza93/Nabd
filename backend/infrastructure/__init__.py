# -*- coding: utf-8 -*-
"""الطبقة التحتية (infrastructure) — محوّلات لأنظمة خارجية.

الوحدات هنا تتعامل مع الملفات وYAML وما شابه. لا تستورد Flask ولا تُسجّل
مسارات؛ الطبقات الأعلى (config/application) تعتمد عليها، بينما `domain`
و`application` يجب ألّا يعتمدا عليها.
"""
from backend.infrastructure.config_file import (
    Paths,
    load_yaml_config,
    resolve_paths,
    write_text_atomic,
)

__all__ = [
    "Paths",
    "load_yaml_config",
    "resolve_paths",
    "write_text_atomic",
]
