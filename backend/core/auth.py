"""جلسات اللوحة وصلاحياتها: مدير (كل شيء)، مشغّل (عمليات دون إعدادات/نسخ)، ومشاهد (قراءة فقط)."""
import hashlib
import hmac
import secrets
import threading
import time

from backend.core import passwords

ADMIN, OPERATOR, VIEWER = "admin", "operator", "viewer"
SESSION_SECONDS = 7 * 86400     # تتجدد مع كل استعمال
MAX_SESSIONS = 500
# ما لا يراه المشاهد حتى بالقراءة: فيه إعدادات ونسخ كاملة من قاعدة البيانات
ADMIN_ONLY_PREFIXES = ("/api/settings", "/api/db/", "/api/tokens", "/api/mfa", "/api/config-backups", "/api/agents", "/api/users")
# ما لا يسمح به المشغّل رغم أنه يكتب: إعدادات النظام والنسخ والصلاحيات
OPERATOR_DENY_PREFIXES = ("/api/settings", "/api/db/", "/api/tokens", "/api/mfa", "/api/config-backups", "/api/agents", "/api/users")


def same(a, b):
    # compare_digest على النصوص يرفض غير ASCII، وكلمة المرور قد تكون عربية
    return hmac.compare_digest(str(a).encode("utf-8"), str(b).encode("utf-8"))


def matches(password, stored):
    """يطابق كلمة المرور مع تجزئة pbkdf2 أو نص صريح قديم (للترحيل)."""
    return passwords.verify_password(password, stored)


def role_for(password, admin_password, viewer_password, operator_password=""):
    """دور صاحب كلمة المرور، أو None إن كانت خاطئة.

    يقبل القيم المجزّأة (pbkdf2_sha256) والنص الصريح القديم معاً حتى تُرحَّل
    كلمات المرور الموجودة تدريجياً.
    """
    if admin_password and matches(password, admin_password):
        return ADMIN
    if operator_password and matches(password, operator_password):
        return OPERATOR
    if admin_password and viewer_password and matches(password, viewer_password):
        return VIEWER
    return None


def allowed(role, method, path):
    if role == ADMIN:
        return True
    if path == "/api/logout":
        return True
    if path in ("/api/passkeys/login/options", "/api/passkeys/login/verify"):
        return True
    read_only = method in ("GET", "HEAD", "OPTIONS")
    if role == VIEWER:
        return read_only and not path.startswith(ADMIN_ONLY_PREFIXES)
    if role == OPERATOR:
        # المشغّل ينفّذ العمليات لكن لا يرى/يغيّر الإعدادات أو النسخ أو الرموز
        if path.startswith(OPERATOR_DENY_PREFIXES):
            return False
        return True
    return False


class Sessions:
    """جلسات في الذاكرة: تسجيل الخروج يلغيها فعلاً، وإعادة التشغيل تنهيها."""

    def __init__(self, clock=time.time):
        self._clock = clock
        self._lock = threading.Lock()
        self._items = {}        # sha256(token) -> [role, expires]

    @staticmethod
    def _key(token):
        return hashlib.sha256(token.encode("utf-8", "replace")).hexdigest()

    def create(self, role, user=None):
        token = secrets.token_urlsafe(32)
        now = self._clock()
        with self._lock:
            for key in [k for k, v in self._items.items() if v[1] <= now]:
                del self._items[key]
            while len(self._items) >= MAX_SESSIONS:
                del self._items[min(self._items, key=lambda k: self._items[k][1])]
            self._items[self._key(token)] = [role, now + SESSION_SECONDS, user]
        return token

    def role(self, token):
        if not token:
            return None
        now = self._clock()
        with self._lock:
            item = self._items.get(self._key(token))
            if not item or item[1] <= now:
                return None
            item[1] = now + SESSION_SECONDS
            return item[0]

    def user(self, token):
        if not token:
            return None
        with self._lock:
            item = self._items.get(self._key(token))
            return item[2] if item and len(item) > 2 else None

    def drop(self, token):
        if token:
            with self._lock:
                self._items.pop(self._key(token), None)

    def clear(self):
        with self._lock:
            self._items.clear()
