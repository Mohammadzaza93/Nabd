#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""اختبار تجزئة كلمات المرور (``backend/core/passwords.py``).

يغطي: صيغة pbkdf2_sha256، التحقق الصحيح/الخاطئ، النص الصريح القديم،
القيم المشوّهة، ودالة ``needs_upgrade``.
"""
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from backend.core import auth, passwords  # noqa: E402

PASSWORD = "كلمة-مرور-عربية-123"


def check_format_and_verify():
    stored = passwords.hash_password(PASSWORD)
    parts = stored.split("$")
    assert len(parts) == 4, stored
    assert parts[0] == "pbkdf2_sha256"
    assert parts[1].isdigit() and int(parts[1]) >= 100000, parts
    assert passwords.is_hashed(stored)
    assert passwords.verify_password(PASSWORD, stored)
    assert not passwords.verify_password(PASSWORD + "x", stored)
    assert not passwords.verify_password("", stored)
    # التجزئة لا تحتوي كلمة المرور نفسها
    assert PASSWORD not in stored


def check_random_salt():
    one = passwords.hash_password("same")
    two = passwords.hash_password("same")
    assert one != two
    assert passwords.verify_password("same", one)
    assert passwords.verify_password("same", two)


def check_legacy_plaintext():
    assert passwords.verify_password("old-pass", "old-pass")
    assert not passwords.verify_password("old-pass", "other")
    assert passwords.needs_upgrade("old-pass") is True
    # العربية تعمل كنص صريح قديم أيضاً
    assert passwords.verify_password(PASSWORD, PASSWORD)


def check_malformed_and_empty():
    assert passwords.verify_password("x", "") is False
    assert passwords.needs_upgrade("") is False
    broken = "pbkdf2_sha256$260000$abcd"          # أجزاء ناقصة
    assert passwords.is_hashed(broken) is False
    assert passwords.verify_password(broken, broken) is False
    assert passwords.verify_password("pbkdf2_sha256$260000$abcd$zzzz",
                                     "pbkdf2_sha256$260000$abcd$zzzz") is False


def check_needs_upgrade():
    current = passwords.hash_password("pw")
    assert passwords.needs_upgrade(current) is False
    weak = passwords.hash_password("pw", iterations=1000)
    assert passwords.is_hashed(weak)
    assert passwords.verify_password("pw", weak)
    assert passwords.needs_upgrade(weak) is True
    assert passwords.needs_upgrade("plain") is True
    assert passwords.needs_upgrade("") is False


def check_auth_role_for_accepts_both():
    admin = passwords.hash_password("admin-pw")
    viewer = passwords.hash_password("viewer-pw")
    operator = passwords.hash_password("operator-pw")
    assert auth.role_for("admin-pw", admin, viewer, operator) == auth.ADMIN
    assert auth.role_for("viewer-pw", admin, viewer, operator) == auth.VIEWER
    assert auth.role_for("operator-pw", admin, viewer, operator) == auth.OPERATOR
    assert auth.role_for("wrong", admin, viewer, operator) is None
    # نص صريح قديم ما زال يعمل حتى يُرحَّل
    assert auth.role_for("legacy", "legacy", "") == auth.ADMIN


def main():
    check_format_and_verify()
    check_random_salt()
    check_legacy_plaintext()
    check_malformed_and_empty()
    check_needs_upgrade()
    check_auth_role_for_accepts_both()
    print("OK")


if __name__ == "__main__":
    main()
