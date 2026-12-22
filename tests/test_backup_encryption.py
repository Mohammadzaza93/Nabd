#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""اختبارات تشفير نسخ قاعدة البيانات بمفتاح خارج config.yaml."""
import base64
import os
import pathlib
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from db import Database


_KEY = base64.urlsafe_b64encode(b"backup-encryption-test-key-32byt").decode()


def _database(tmp_path):
    cfg = {
        "driver": "sqlite",
        "sqlite_path": "nabd.db",
        "backup": {"dir": "backups", "enabled": False},
    }
    db = Database(str(tmp_path), cfg)
    db.init_schema()
    return db


def test_backup_is_encrypted_and_restorable(tmp_path, monkeypatch):
    monkeypatch.setenv("NABD_BACKUP_ENCRYPTION_KEY", _KEY)
    monkeypatch.delenv("NABD_BACKUP_KEY_FILE", raising=False)
    db = _database(tmp_path)

    created = db.create_backup("security")
    path = tmp_path / "backups" / created["name"]
    assert path.read_bytes().startswith(b"NABDENC1")
    assert b"SQLite format 3" not in path.read_bytes()
    item = next(x for x in db.list_backups() if x["name"] == created["name"])
    assert item["encrypted"] is True and item["verified"] is True
    assert db.restore_test(created["name"])["ok"] is True


def test_backup_key_file_is_supported_and_permissions_are_checked(tmp_path, monkeypatch):
    key_file = tmp_path / "backup.key"
    key_file.write_text(_KEY, encoding="ascii")
    if os.name != "nt":
        key_file.chmod(0o600)
    monkeypatch.delenv("NABD_BACKUP_ENCRYPTION_KEY", raising=False)
    monkeypatch.setenv("NABD_BACKUP_KEY_FILE", str(key_file))
    assert _database(tmp_path).create_backup("keyfile")["ok"] is True

    if os.name != "nt":
        key_file.chmod(0o644)
        with pytest.raises(RuntimeError, match="ملف مفتاح"):
            _database(tmp_path).create_backup("bad-permissions")


def test_missing_or_tampered_backup_key_fails_closed(tmp_path, monkeypatch):
    db = _database(tmp_path)
    monkeypatch.delenv("NABD_BACKUP_ENCRYPTION_KEY", raising=False)
    monkeypatch.delenv("NABD_BACKUP_KEY_FILE", raising=False)
    with pytest.raises(RuntimeError, match="مفتاح تشفير النسخ"):
        db.create_backup("missing-key")

    monkeypatch.setenv("NABD_BACKUP_ENCRYPTION_KEY", _KEY)
    created = db.create_backup("tamper")
    path = tmp_path / "backups" / created["name"]
    data = bytearray(path.read_bytes())
    data[-1] ^= 0x01
    path.write_bytes(data)
    (path.with_name(path.name + ".sha256")).unlink()
    result = db.restore_test(created["name"])
    assert result["ok"] is False
    assert "تشفير" in result["error"]
