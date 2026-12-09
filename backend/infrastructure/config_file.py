# -*- coding: utf-8 -*-
"""محوّل نظام الملفات لملفات الإعدادات (infrastructure).

مسارات Nabd، وقراءة YAML الآمنة، والكتابة الذرّية. منطق نقي بلا Flask/DB،
لكنه يلمس نظام الملفات لذلك يقع في الطبقة التحتية لا في `domain`.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

import yaml


@dataclass(frozen=True)
class Paths:
    """مسارات Nabd الأساسية: مجلد البيانات وملفات الإعدادات/الأجهزة/القاعدة."""

    base: Path
    config: Path
    devices: Path
    db: Path


def resolve_paths(base=None) -> Paths:
    """يعيد مسارات Nabd. يحترم `base` ثم `NABD_HOME`. لا يقرأ أي ملف."""
    base_path = Path(base or os.environ.get("NABD_HOME") or ".").resolve()
    return Paths(
        base=base_path,
        config=base_path / "config.yaml",
        devices=base_path / "devices.csv",
        db=base_path / "nabd.db",
    )


def load_yaml_config(path) -> dict:
    """يحمّل YAML ويتحقق أن المحتوى قاموس؛ يرفع ValueError للقيم غير الصالحة."""
    with Path(path).open(encoding="utf-8") as f:
        data = yaml.safe_load(f) or {}
    if not isinstance(data, dict):
        raise ValueError("config.yaml يجب أن يحتوي على قاموس إعدادات")
    return data


def write_text_atomic(path, text, *, newline="\n") -> None:
    """يكتب نصاً إلى ملف عبر ملف مؤقت ثم `os.replace` (كتابة ذرّية آمنة)."""
    path = Path(path)
    tmp = Path(str(path) + ".tmp")
    with tmp.open("w", encoding="utf-8", newline=newline) as f:
        f.write(text)
    os.replace(tmp, path)
