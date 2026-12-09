# -*- coding: utf-8 -*-
"""تنقية القواميس من المفاتيح الحساسة (domain نقي).

لا تسرّب كلمات المرور أو الرموز أو مجتمعات SNMP في أي مخرجات API.
"""
from __future__ import annotations

from typing import Any

SENSITIVE_KEYS = {
    "password", "pass", "secret", "token", "api_key", "apikey",
    "snmp_community", "community", "mfa_secret", "auth_password",
    "priv_password", "private_key", "authorization", "cookie", "session",
}

_SENSITIVE_WORDS = ("password", "secret", "token", "community", "private_key")


def is_sensitive(key: str) -> bool:
    """هل المفتاح حساس ويجب حذفه من المخرجات؟"""
    k = str(key or "").lower()
    return k in SENSITIVE_KEYS or any(word in k for word in _SENSITIVE_WORDS)


def scrub(obj: Any) -> Any:
    """ينسخ القواميس/القوائم محذوفاً منها المفاتيح الحساسة (تعاودياً)."""
    if isinstance(obj, dict):
        return {str(k): scrub(v) for k, v in obj.items() if not is_sensitive(str(k))}
    if isinstance(obj, list):
        return [scrub(v) for v in obj]
    return obj
