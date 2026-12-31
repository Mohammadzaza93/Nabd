# -*- coding: utf-8 -*-
"""Named user accounts."""
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from backend.core import auth  # noqa: E402
from backend.services import users  # noqa: E402


def test_user_lifecycle(tmp_path):
    path = str(tmp_path / "users.json")
    users.create_user(path, "ahmad", "secret-pass", "operator")
    users.create_user(path, "sara", "another-pass", "viewer")
    assert users.verify_user(path, "ahmad", "secret-pass") == "operator"
    assert users.verify_user(path, "ahmad", "wrong") is None
    assert users.verify_user(path, "ghost", "secret-pass") is None
    assert [u["username"] for u in users.list_users(path)] == ["ahmad", "sara"]
    assert oct(os.stat(path).st_mode)[-3:] == "600"
    with pytest.raises(ValueError):
        users.create_user(path, "ahmad", "secret-pass", "admin")
    with pytest.raises(ValueError):
        users.create_user(path, "x", "secret-pass", "admin")
    with pytest.raises(ValueError):
        users.create_user(path, "omar", "short", "admin")
    assert users.delete_user(path, "sara")
    assert not users.delete_user(path, "sara")


def test_users_api_is_admin_only():
    assert not auth.allowed("viewer", "GET", "/api/users")
    assert not auth.allowed("operator", "POST", "/api/users")
    assert auth.allowed("admin", "POST", "/api/users")


def test_session_carries_username():
    sessions = auth.Sessions()
    token = sessions.create("operator", "ahmad")
    assert sessions.role(token) == "operator"
    assert sessions.user(token) == "ahmad"
    legacy = sessions.create("admin")
    assert sessions.user(legacy) is None
