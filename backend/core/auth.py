"""جلسات اللوحة وصلاحياتها: مدير (كل شيء) ومشاهد (قراءة فقط)."""
import hashlib
import hmac
import secrets
import threading
import time

ADMIN, VIEWER = "admin", "viewer"
SESSION_SECONDS = 7 * 86400     # تتجدد مع كل استعمال
MAX_SESSIONS = 500
# ما لا يراه المشاهد حتى بالقراءة: فيه إعدادات ونسخ كاملة من قاعدة البيانات
ADMIN_ONLY_PREFIXES = ("/api/settings", "/api/db/")


def same(a, b):
    # compare_digest على النصوص يرفض غير ASCII، وكلمة المرور قد تكون عربية
    return hmac.compare_digest(str(a).encode("utf-8"), str(b).encode("utf-8"))


def role_for(password, admin_password, viewer_password):
    """دور صاحب كلمة المرور، أو None إن كانت خاطئة."""
    if admin_password and same(password, admin_password):
        return ADMIN
    if admin_password and viewer_password and same(password, viewer_password):
        return VIEWER
    return None


def allowed(role, method, path):
    if role == ADMIN:
        return True
    if path == "/api/logout":
        return True
    return method in ("GET", "HEAD", "OPTIONS") and not path.startswith(ADMIN_ONLY_PREFIXES)


class Sessions:
    """جلسات في الذاكرة: تسجيل الخروج يلغيها فعلاً، وإعادة التشغيل تنهيها."""

    def __init__(self, clock=time.time):
        self._clock = clock
        self._lock = threading.Lock()
        self._items = {}        # sha256(token) -> [role, expires]

    @staticmethod
    def _key(token):
        return hashlib.sha256(token.encode("utf-8", "replace")).hexdigest()

    def create(self, role):
        token = secrets.token_urlsafe(32)
        now = self._clock()
        with self._lock:
            for key in [k for k, v in self._items.items() if v[1] <= now]:
                del self._items[key]
            while len(self._items) >= MAX_SESSIONS:
                del self._items[min(self._items, key=lambda k: self._items[k][1])]
            self._items[self._key(token)] = [role, now + SESSION_SECONDS]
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

    def drop(self, token):
        if token:
            with self._lock:
                self._items.pop(self._key(token), None)

    def clear(self):
        with self._lock:
            self._items.clear()
