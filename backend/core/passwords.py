# -*- coding: utf-8 -*-
"""تجزئة كلمات المرور والتحقق منها (PBKDF2-HMAC-SHA256، من مكتبة بايثون).

الصيغة المحفوظة::

    pbkdf2_sha256$600000$<salt-hex>$<hash-hex>

- لا تعتمد على أي مكتبة خارجية.
- ``verify_password`` تقبل أيضاً النص الصريح القديم مؤقتاً حتى تُرحَّل كلمات
  المرور الموجودة في ``config.yaml`` تلقائياً بعد أول دخول ناجح.
- ``needs_upgrade`` تحدّد ما إذا كانت القيمة المخزّنة تحتاج إعادة تجزئة/ترحيل.
"""
from __future__ import annotations

import hashlib
import hmac
import secrets

ALGORITHM = "pbkdf2_sha256"
# توصية OWASP (2023+) لـ PBKDF2-HMAC-SHA256. كلمات المرور القديمة تُرحَّل
# تلقائياً عند أول دخول ناجح لأن needs_upgrade() تقارن عدد التكرارات.
ITERATIONS = 600000
SALT_BYTES = 16
_SEP = "$"
_HEX = set("0123456789abcdef")


def hash_password(password, *, iterations=ITERATIONS, salt=None):
    """يعيد تجزئة ``password`` بصيغة pbkdf2_sha256 القابلة للتخزين."""
    text = str(password or "")
    if salt is None:
        salt = secrets.token_hex(SALT_BYTES)
    salt = str(salt)
    digest = hashlib.pbkdf2_hmac(
        "sha256", text.encode("utf-8"), salt.encode("utf-8"), int(iterations)
    ).hex()
    return _SEP.join((ALGORITHM, str(int(iterations)), salt, digest))


def is_hashed(stored):
    """هل القيمة المخزّنة تجزئة صحيحة بهذه الصيغة؟"""
    parts = str(stored or "").split(_SEP)
    if len(parts) != 4 or parts[0] != ALGORITHM:
        return False
    _algo, iterations, salt, digest = parts
    if not iterations.isdigit() or int(iterations) <= 0:
        return False
    if not salt or not digest:
        return False
    return len(digest) % 2 == 0 and all(ch in _HEX for ch in digest.lower())


def verify_password(password, stored):
    """يتحقق من كلمة المرور مقابل تجزئة أو نص صريح قديم.

    المقارنة تتم بزمن ثابت. القيم المشوّهة التي تشبه التجزئة تُرفض ولا تُقارن
    كنص صريح.
    """
    stored = str(stored or "")
    if not stored:
        return False
    if is_hashed(stored):
        _algo, iterations, salt, digest = stored.split(_SEP)
        try:
            expected = hashlib.pbkdf2_hmac(
                "sha256", str(password or "").encode("utf-8"),
                salt.encode("utf-8"), int(iterations)).hex()
        except (TypeError, ValueError):
            return False
        return hmac.compare_digest(expected, digest.lower())
    if stored.startswith(ALGORITHM + _SEP):
        # تبدو كتجزئة لكنها مشوّهة: لا تسمح بالدخول بمطابقتها كنص.
        return False
    return hmac.compare_digest(str(password or "").encode("utf-8"),
                               stored.encode("utf-8"))


def needs_upgrade(stored):
    """True إذا كانت القيمة نصاً صريحاً أو تجزئة بإعدادات أقدم/أضعف."""
    stored = str(stored or "")
    if not stored:
        return False
    if not is_hashed(stored):
        return True
    _algo, iterations, _salt, _digest = stored.split(_SEP)
    return int(iterations) < ITERATIONS
