#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""اختبار طبقة قاعدة البيانات والنسخ الاحتياطي (SQLite أو PostgreSQL)."""
import os
import sys
import time

os.environ.setdefault("NABD_BACKUP_ENCRYPTION_KEY", "MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDA=")

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import yaml  # noqa: E402
from db import Database  # noqa: E402

CFG_PATH = os.path.join(ROOT, "config.yaml")
# config.yaml مستبعد من Git لأسباب أمنية؛ في CI نستخدم النموذج الآمن.
if not os.path.exists(CFG_PATH):
    CFG_PATH = os.path.join(ROOT, "config.example.yaml")
with open(CFG_PATH, encoding="utf-8") as f:
    cfg = yaml.safe_load(f) or {}

db_cfg = dict(cfg.get("database") or {})
if os.environ.get("NABD_TEST_DB_DRIVER"):
    db_cfg["driver"] = os.environ["NABD_TEST_DB_DRIVER"]

db = Database(ROOT, db_cfg)
db.ensure_postgres()  # لا يفعل شيئاً في وضع SQLite/CI
try:
    db.init_schema()
except Exception as e:
    print("تعذر تهيئة المحرك المضبوط:", e)
st = db.status()
if not st["connected"] and st["driver"] == "postgres":
    raise RuntimeError("PostgreSQL configured but unavailable: %s" % st.get("error"))
print("driver:", st["driver"], "connected:", st["connected"], st["version"])
assert st["connected"], st.get("error")
assert "pool" in st and "idle" in st["pool"], st.get("pool")

h = db.health_report()
print("health:", h["state"], h["latency_ms"], "ms", len(h["recommendations"]), "tips")
assert h["connected"] and isinstance(h["recommendations"], list)
assert h["pool"]["max"] >= 1

now = time.time()
name = "TEST-DB-%d" % int(now)
db.query("INSERT INTO events VALUES (?,?,?,?)", (now, name, "127.0.0.1", "test"))
rows = db.query("SELECT etype FROM events WHERE name=?", (name,))
print("insert/select:", rows)
assert rows and rows[0][0] == "test"
db.query("DELETE FROM events WHERE name=?", (name,))

db.upsert("maintenance", {"name": name, "until": now + 60}, conflict="name")
print("upsert:", db.query("SELECT until FROM maintenance WHERE name=?", (name,)))
db.query("DELETE FROM maintenance WHERE name=?", (name,))

backup = db.create_backup("test")
print("backup:", backup["name"], backup["bytes"])
assert backup["ok"]
found = [b for b in db.list_backups() if b["name"] == backup["name"]]
print("verify:", found[0]["verified"] if found else None)
assert found and found[0]["verified"] is True
print("delete:", db.delete_backup(backup["name"]))
assert not db.delete_backup(backup["name"])
print("OK: database + backups")
