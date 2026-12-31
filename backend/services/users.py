# -*- coding: utf-8 -*-
"""حسابات مستخدمين بأسماء حقيقية (إضافة لكلمات مرور الأدوار القديمة).

تُحفظ في users.json بجانب الإعدادات بصلاحيات 0600، وكلمات المرور مجزّأة
pbkdf2 بنفس صيغة كلمات مرور الأدوار. كل حساب له دور واحد من الأدوار
الثلاثة، فيعمل مع كل صلاحيات RBAC الحالية دون تغيير.
"""
from __future__ import annotations

import json
import os
import re
import threading
import time

from backend.core import passwords

ROLES = ("admin", "operator", "viewer")
_NAME_RE = re.compile(r"^[\w.\-]{2,40}$", re.UNICODE)
_LOCK = threading.Lock()


def _load(path):
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _save(path, data):
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=False)
    os.replace(tmp, path)


def list_users(path):
    return [{"username": name, "role": rec.get("role"),
             "created": rec.get("created")}
            for name, rec in sorted(_load(path).items())]


def create_user(path, username, password, role):
    username = str(username or "").strip()
    if not _NAME_RE.match(username):
        raise ValueError("اسم المستخدم: 2-40 حرفاً (حروف وأرقام و . _ -)")
    if role not in ROLES:
        raise ValueError("دور غير صالح")
    if len(str(password or "")) < 8:
        raise ValueError("كلمة المرور 8 أحرف على الأقل")
    with _LOCK:
        data = _load(path)
        if username in data:
            raise ValueError("اسم المستخدم موجود مسبقاً")
        data[username] = {"role": role,
                          "hash": passwords.hash_password(password),
                          "created": int(time.time())}
        _save(path, data)
    return {"username": username, "role": role}


def delete_user(path, username):
    with _LOCK:
        data = _load(path)
        if username not in data:
            return False
        del data[username]
        _save(path, data)
        return True


def verify_user(path, username, password):
    """دور المستخدم إن صحّت كلمة المرور، وإلا None."""
    rec = _load(path).get(str(username or "").strip())
    if not rec:
        # تجزئة وهمية لمعادلة التوقيت مع مستخدم موجود
        passwords.verify_password(password or "", passwords.hash_password("x"))
        return None
    if passwords.verify_password(password or "", rec.get("hash") or ""):
        return rec.get("role") if rec.get("role") in ROLES else None
    return None
