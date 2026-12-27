# -*- coding: utf-8 -*-
"""مخزن الأجهزة (CSV) وعمليات CRUD — منقول من nabd.py لتقليص الملف."""

from __future__ import annotations

import csv
import json
import os
import shutil
import threading
import time
from datetime import datetime


DEFAULT_CSV_FIELDS = ("name", "ip", "kind", "parent", "group", "snmp",
                      "snmp_community", "profile", "cpu_warn", "mem_warn",
                      "rtt_warn", "sfp_rx_min", "sensors", "parent_port", "agent", "mac",
                      "site", "location", "gps", "provider", "model", "peer", "band")


class DeviceStore:
    """مدير تخزين الأجهزة وحالتها المشتركة.

    يملك تفاصيل ملف devices.csv وأقفال القراءة/الكتابة، بينما تُحقن له
    حالة التطبيق والـ callbacks حتى يبقى التخزين مستقلاً عن Flask وnabd.py.
    """

    def __init__(self, path, *, log, csv_fields=DEFAULT_CSV_FIELDS):
        self.path = os.fspath(path)
        self.log = log
        self.csv_fields = tuple(csv_fields)
        self.lock = threading.RLock()
        self.csv_lock = threading.RLock()
        self.devs = {}
        self.make_dev = None
        self.normalize_fn = None
        self.dev_settings = None
        self.close_incidents = None
        self.db_exec = None
        self.runtime = None
        self.ping_tracker_get = None

    def bind_state(self, *, lock, csv_lock, devs, make_dev, normalize,
                   dev_settings, close_incidents, db_exec, runtime,
                   ping_tracker_get):
        """يربط الحالة الحية للتطبيق دون نقلها أو نسخها إلى الخدمة."""
        self.lock = lock
        self.csv_lock = csv_lock
        self.devs = devs
        self.make_dev = make_dev
        self.normalize_fn = normalize
        self.dev_settings = dev_settings
        self.close_incidents = close_incidents
        self.db_exec = db_exec
        self.runtime = runtime
        self.ping_tracker_get = ping_tracker_get

    def read_rows(self):
        return read_csv_rows(self.path, csv_fields=self.csv_fields, log=self.log)

    def write_rows(self, rows, fields=None):
        return write_csv_rows(self.path, rows, csv_fields=self.csv_fields, fields=fields)

    def backup(self, path):
        return backup_file(path, log=self.log)

    def load(self, *, valid_ip):
        return load_devices(self.path, log=self.log, valid_ip=valid_ip, make_dev=self.make_dev)

    def normalize(self, data):
        return self.normalize_fn(data)

    def add(self, data):
        return add_device(data, normalize=self.normalize, lock=self.lock, devs=self.devs,
                          csv_lock=self.csv_lock, read_rows=self.read_rows,
                          write_rows=self.write_rows, make_dev=self.make_dev)

    def update(self, old_name, data):
        return update_device(
            old_name, data, normalize=self.normalize, lock=self.lock, devs=self.devs,
            csv_lock=self.csv_lock, read_rows=self.read_rows, write_rows=self.write_rows,
            make_dev=self.make_dev, dev_settings=self.dev_settings,
            close_incidents=self.close_incidents, db_exec=self.db_exec, log=self.log,
            runtime=self.runtime,
        )

    def delete(self, name):
        return delete_device(
            name, lock=self.lock, devs=self.devs, csv_lock=self.csv_lock,
            read_rows=self.read_rows, write_rows=self.write_rows,
            ping_tracker_get=self.ping_tracker_get, close_incidents=self.close_incidents,
            db_exec=self.db_exec, log=self.log,
        )


def read_csv_rows(path, *, csv_fields, log):
    """يقرأ devices.csv مع الحفاظ على أي أعمدة إضافية أضافها المستخدم."""
    if not os.path.exists(path):
        return [], list(csv_fields)
    try:
        with open(path, encoding="utf-8-sig", newline="") as f:
            reader = csv.DictReader(f)
            fields = []
            for fld in (reader.fieldnames or []):
                key = str(fld).strip().lower()
                if key and key not in fields:
                    fields.append(key)
            for need in csv_fields:
                if need not in fields:
                    fields.append(need)
            rows = []
            for row in reader:
                clean = {}
                for k, v in row.items():
                    if k is None:
                        continue
                    clean[str(k).strip().lower()] = "" if v is None else str(v).strip()
                if any(clean.values()):
                    rows.append(clean)
            return rows, fields
    except (OSError, csv.Error) as e:
        log(f"تعذر قراءة devices.csv: {e}")
        return [], list(csv_fields)


def write_csv_rows(path, rows, *, csv_fields, fields=None):
    """كتابة آمنة: ملف مؤقت ثم استبدال، حتى لا يتلف devices.csv عند الانقطاع."""
    fields = [str(x).strip().lower() for x in (fields or csv_fields)]
    for need in csv_fields:
        if need not in fields:
            fields.append(need)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8-sig", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore", lineterminator="\n")
        w.writeheader()
        for row in rows:
            w.writerow({k: row.get(k, "") for k in fields})
    os.replace(tmp, path)


def backup_file(path, *, log):
    if not os.path.exists(path):
        return None
    dest = path + ".bak-" + datetime.now().strftime("%Y%m%d-%H%M%S")
    try:
        shutil.copy2(path, dest)
        return dest
    except OSError as e:
        log(f"تعذر إنشاء نسخة احتياطية لـ {os.path.basename(path)}: {e}")
        return None


def load_devices(path, *, log, valid_ip, make_dev):
    devs = {}
    if not os.path.exists(path):
        log(f"تحذير: لم أجد {path}")
        return devs
    try:
        f = open(path, encoding="utf-8-sig", newline="")
    except OSError as e:
        log(f"تعذر فتح devices.csv: {e}")
        return devs

    with f:
        reader = csv.DictReader(f)
        fields = [str(x).strip().lower() for x in (reader.fieldnames or [])]
        if "name" not in fields or "ip" not in fields:
            log("تحذير: devices.csv يجب أن يحتوي على العمودين name و ip")
            return devs
        for line_no, row in enumerate(reader, start=2):
            row = {str(k).strip().lower(): v for k, v in row.items() if k is not None}
            name = (row.get("name") or "").strip()
            ip = (row.get("ip") or "").strip()
            if not name or name.startswith("#") or not ip:
                continue
            if not valid_ip(ip):
                log(f"تحذير: عنوان غير صالح في devices.csv السطر {line_no}: {ip} ({name})")
                continue
            if name in devs:
                log(f"تحذير: الاسم مكرر في devices.csv وتم تجاهل السطر {line_no}: {name}")
                continue
            d = make_dev(row)
            if d["parent"] == name:
                d["parent"] = ""
            devs[name] = d
    return devs


def normalize_device(data, *, valid_ip, parse_sensors):
    """يتحقق من بيانات جهاز قادمة من اللوحة أو الإعداد التفاعلي."""
    name = str(data.get("name") or "").strip()
    ip = str(data.get("ip") or "").strip()
    kind = str(data.get("kind") or "device").strip() or "device"
    parent = str(data.get("parent") or "").strip()
    group = str(data.get("group") or "").strip() or "عام"
    snmp_mode = str(data.get("snmp") or "").strip().lower()
    if snmp_mode not in ("", "auto", "on", "off", "1", "0", "yes", "no", "true", "false"):
        snmp_mode = "auto"
    if snmp_mode in ("1", "yes", "true", "on"):
        snmp_mode = "on"
    elif snmp_mode in ("0", "no", "false", "off"):
        snmp_mode = "off"
    community = str(data.get("snmp_community") or "").strip()
    profile = str(data.get("profile") or "auto").strip().lower() or "auto"
    if profile not in ("auto", "mikrotik", "routeros", "ubiquiti", "ubnt", "generic"):
        profile = "auto"
    if not name:
        raise ValueError("اكتب اسم الجهاز")
    if len(name) > 64:
        raise ValueError("اسم الجهاز طويل جداً (64 حرفاً كحد أقصى)")
    if not valid_ip(ip):
        raise ValueError("عنوان IP غير صالح")
    if len(kind) > 32 or len(group) > 64 or len(parent) > 64:
        raise ValueError("قيمة طويلة جداً")
    if len(community) > 64:
        raise ValueError("اسم مجتمع SNMP طويل جداً")
    if parent == name:
        raise ValueError("لا يمكن أن يتبع الجهاز نفسه")

    def threshold(key, label, low, high, as_float=False):
        raw = str(data.get(key) or "").strip()
        if not raw:
            return ""
        try:
            value = float(raw) if as_float else int(raw)
        except (TypeError, ValueError):
            raise ValueError(f"{label}: اكتب رقماً صحيحاً") from None
        if value != value or abs(value) == float("inf"):
            raise ValueError(f"{label}: قيمة غير صالحة")
        if not low <= value <= high:
            raise ValueError(f"{label}: يجب أن يكون بين {low} و {high}")
        return value

    sensors = parse_sensors(data.get("sensors"), strict=True)
    for s in sensors:
        if s["warn"] and s["crit"]:
            if s["low"] and s["crit"] > s["warn"]:
                raise ValueError(f"حد الخطر في «{s['name']}» يجب أن يكون أقل من حد التحذير")
            if not s["low"] and s["crit"] < s["warn"]:
                raise ValueError(f"حد الخطر في «{s['name']}» يجب أن يكون أكبر من حد التحذير")
    sensors_text = (json.dumps(sensors, ensure_ascii=False, separators=(",", ":"))
                    if sensors else "")

    parent_port = str(data.get("parent_port") or "").strip()[:64] if parent else ""
    agent = str(data.get("agent") or "").strip()[:64]
    mac = str(data.get("mac") or "").strip().lower().replace('-', ':')
    if mac:
        import re as _re
        if not _re.fullmatch(r'[0-9a-f]{2}(:[0-9a-f]{2}){5}', mac):
            # allow bare format
            bare = _re.sub(r'[^0-9a-f]', '', mac)
            if len(bare) == 12:
                mac = ':'.join(bare[i:i+2] for i in range(0,12,2))
            else:
                raise ValueError("عنوان MAC غير صالح")
    site = str(data.get("site") or "").strip()[:80]
    location = str(data.get("location") or "").strip()[:120]
    gps = str(data.get("gps") or "").strip()[:64]
    provider = str(data.get("provider") or "").strip()[:80]
    model = str(data.get("model") or "").strip()[:80]
    peer = str(data.get("peer") or "").strip()[:80]
    band = str(data.get("band") or "").strip()[:40]

    return {"name": name, "ip": ip, "kind": kind, "parent": parent, "group": group,
            "parent_port": parent_port,
            "agent": agent,
            "mac": mac,
            "site": site, "location": location, "gps": gps,
            "provider": provider, "model": model, "peer": peer, "band": band,
            "snmp": snmp_mode, "snmp_community": community, "profile": profile,
            "cpu_warn": threshold("cpu_warn", "حد CPU", 1, 100),
            "mem_warn": threshold("mem_warn", "حد الذاكرة", 1, 100),
            "rtt_warn": threshold("rtt_warn", "حد التأخير", 1, 600000, True),
            "sfp_rx_min": threshold("sfp_rx_min", "حد SFP", -60, 10, True),
            "sensors": sensors_text}


def add_device(data, *, normalize, lock, devs, csv_lock, read_rows, write_rows, make_dev):
    row = normalize(data)
    with lock:
        for d in devs.values():
            if d["name"].lower() == row["name"].lower():
                raise ValueError("اسم الجهاز مستخدم مسبقاً")
            if d["ip"] == row["ip"]:
                raise ValueError(f"عنوان IP مستخدم بالفعل للجهاز {d['name']}")
    with csv_lock:
        rows, fields = read_rows()
        for r in rows:
            if (r.get("name") or "").strip().lower() == row["name"].lower():
                raise ValueError("اسم الجهاز مستخدم مسبقاً")
            if (r.get("ip") or "").strip() == row["ip"]:
                raise ValueError(f"عنوان IP مستخدم بالفعل للجهاز {(r.get('name') or '').strip()}")
        rows.append(row)
        write_rows(rows, fields)
    with lock:
        devs[row["name"]] = make_dev(row)
    return row


def update_device(old_name, data, *, normalize, lock, devs, csv_lock, read_rows, write_rows,
                  make_dev, dev_settings, close_incidents, db_exec, log, runtime):
    row = normalize(data)
    with csv_lock:
        rows, fields = read_rows()
        idx = next((i for i, r in enumerate(rows)
                    if (r.get("name") or "").strip() == old_name), None)
        if idx is None:
            raise ValueError("لم أجد الجهاز")
        for i, r in enumerate(rows):
            if i == idx:
                continue
            if (r.get("name") or "").strip().lower() == row["name"].lower():
                raise ValueError("اسم الجهاز مستخدم بالفعل")
            if (r.get("ip") or "").strip() == row["ip"]:
                raise ValueError(f"عنوان IP مستخدم بالفعل للجهاز {(r.get('name') or '').strip()}")
        # احتفظ بـ SNMP community/port القديمة إن لم يرسلها النموذج
        if not row["snmp_community"] and not data.get("clear_snmp_community"):
            row["snmp_community"] = (rows[idx].get("snmp_community") or "").strip()
        if "parent_port" not in data and row["parent"]:
            row["parent_port"] = (rows[idx].get("parent_port") or "").strip()
        merged = dict(rows[idx])
        merged.update(row)
        rows[idx] = merged
        if old_name != row["name"]:
            for r in rows:
                if (r.get("parent") or "").strip() == old_name:
                    r["parent"] = row["name"]
        write_rows(rows, fields)
    with lock:
        old = devs.pop(old_name, None)
        if old and old_name == row["name"] and old["ip"] == row["ip"]:
            old.update({k: row[k] for k in ("kind", "parent", "group", "snmp",
                                            "snmp_community", "profile", "parent_port")})
            old["limits"] = dev_settings(row)
            devs[row["name"]] = old
        else:
            devs[row["name"]] = make_dev(row)
        for d in devs.values():
            if d["parent"] == old_name and old_name != row["name"]:
                d["parent"] = row["name"]
    if old_name != row["name"]:
        close_incidents(old_name, time.time())
        try:
            db_exec("UPDATE wifi_clients SET ap=? WHERE ap=?", (row["name"], old_name))
        except Exception as e:
            log(f"تعذر نقل بيانات العملاء بعد تغيير اسم {old_name}: {e}")
        with runtime.snmp_lock:
            for store in (runtime.snmp_state, runtime.snmp_history, runtime.snmp_prev):
                if old_name in store:
                    store[row["name"]] = store.pop(old_name)
            for key, _when in list(runtime.snmp_alerts.items()):
                if key[1] == old_name:
                    runtime.snmp_alerts[(key[0], row["name"], key[2])] = runtime.snmp_alerts.pop(key)
    return row


def delete_device(name, *, lock, devs, csv_lock, read_rows, write_rows, ping_tracker_get,
                  close_incidents, db_exec, log):
    with csv_lock:
        rows, fields = read_rows()
        kept = [r for r in rows if (r.get("name") or "").strip() != name]
        if len(kept) == len(rows):
            return False
        for r in kept:
            if (r.get("parent") or "").strip() == name:
                r["parent"] = ""
        write_rows(kept, fields)
    with lock:
        devs.pop(name, None)
        tracker = ping_tracker_get() if callable(ping_tracker_get) else ping_tracker_get
        if tracker is not None:
            tracker.forget(name)
        for d in devs.values():
            if d["parent"] == name:
                d["parent"] = ""
    close_incidents(name, time.time())
    try:
        db_exec("DELETE FROM sensor_samples WHERE name=?", (name,))
        db_exec("DELETE FROM wifi_clients WHERE ap=?", (name,))
    except Exception as e:
        log(f"تعذر تنظيف بيانات الجهاز المحذوف {name}: {e}")
    return True
