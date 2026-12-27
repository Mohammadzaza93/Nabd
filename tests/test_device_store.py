#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""اختبارات مخزن الأجهزة بعد فصل CRUD وdevices.csv عن nabd.py."""
from pathlib import Path
from types import SimpleNamespace
import sys

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from backend.services.device_store import DeviceStore, DEFAULT_CSV_FIELDS


def _row(name, ip, parent="", **extra):
    row = {
        "name": name,
        "ip": ip,
        "kind": "router",
        "parent": parent,
        "group": "عام",
        "snmp": "auto",
        "snmp_community": "",
        "profile": "auto",
        "parent_port": "",
        "sensors": "",
    }
    row.update(extra)
    return row


def _device(row):
    result = dict(row)
    result.setdefault("limits", {})
    return result


def _normalizer(data):
    name = str(data.get("name") or "").strip()
    ip = str(data.get("ip") or "").strip()
    if not name or not ip:
        raise ValueError("name and ip required")
    return _row(name, ip, str(data.get("parent") or "").strip(),
                parent_port=str(data.get("parent_port") or ""))


def _store(tmp_path):
    csv_path = Path(tmp_path) / "devices.csv"
    csv_path.write_text(
        "name,ip,kind,parent,group,snmp,snmp_community,profile,parent_port,sensors\n"
        "CORE,192.0.2.1,router,,,,auto,,\n"
        "EDGE,192.0.2.2,switch,CORE,عام,,,,ge-0/0/1,\n",
        encoding="utf-8",
    )
    devs = {"CORE": _device(_row("CORE", "192.0.2.1")),
            "EDGE": _device(_row("EDGE", "192.0.2.2", "CORE", parent_port="ge-0/0/1"))}
    runtime = SimpleNamespace(
        snmp_lock=__import__("threading").RLock(),
        snmp_state={"CORE": {"ok": True}, "EDGE": {"ok": True}},
        snmp_history={"CORE": [], "EDGE": []},
        snmp_prev={"CORE": {}, "EDGE": {}},
        snmp_alerts={("critical", "CORE", "cpu"): 1, ("critical", "EDGE", "cpu"): 1},
    )
    calls = []
    store = DeviceStore(csv_path, log=lambda message: calls.append(message))
    store.bind_state(
        lock=__import__("threading").RLock(),
        csv_lock=__import__("threading").RLock(),
        devs=devs,
        make_dev=_device,
        normalize=_normalizer,
        dev_settings=lambda row: {"cpu_warn": row.get("cpu_warn", "")},
        close_incidents=lambda name, when: calls.append(("incident", name)),
        db_exec=lambda sql, args=(): calls.append((sql, args)),
        runtime=runtime,
        ping_tracker_get=lambda: None,
    )
    return store, devs, runtime, calls


def test_csv_round_trip_preserves_extra_fields(tmp_path):
    store, _devs, _runtime, _calls = _store(tmp_path)
    rows, fields = store.read_rows()
    assert {row["name"] for row in rows} == {"CORE", "EDGE"}
    assert all(field in fields for field in DEFAULT_CSV_FIELDS)
    rows[1]["site"] = "branch-a"
    store.write_rows(rows, fields)
    saved, saved_fields = store.read_rows()
    assert next(row for row in saved if row["name"] == "EDGE")["site"] == "branch-a"
    assert "site" in saved_fields


def test_add_rejects_duplicate_name_and_ip(tmp_path):
    store, _devs, _runtime, _calls = _store(tmp_path)
    with pytest.raises(ValueError, match="اسم الجهاز"):
        store.add({"name": "core", "ip": "192.0.2.10"})
    with pytest.raises(ValueError, match="عنوان IP"):
        store.add({"name": "OTHER", "ip": "192.0.2.2"})


def test_update_renames_device_and_preserves_parent_relationship(tmp_path):
    store, devs, runtime, calls = _store(tmp_path)
    result = store.update("CORE", {"name": "CORE-NEW", "ip": "192.0.2.10"})
    assert result["name"] == "CORE-NEW"
    assert "CORE" not in devs and "CORE-NEW" in devs
    rows, _fields = store.read_rows()
    edge = next(row for row in rows if row["name"] == "EDGE")
    assert edge["parent"] == "CORE-NEW"
    assert devs["EDGE"]["parent"] == "CORE-NEW"
    assert "CORE-NEW" in runtime.snmp_state
    assert "CORE" not in runtime.snmp_state
    assert any(call[0] == "incident" and call[1] == "CORE" for call in calls)


def test_delete_clears_children_parent_and_related_data(tmp_path):
    store, devs, _runtime, calls = _store(tmp_path)
    assert store.delete("CORE") is True
    assert "CORE" not in devs
    rows, _fields = store.read_rows()
    assert next(row for row in rows if row["name"] == "EDGE")["parent"] == ""
    assert any(str(call[0]).startswith("DELETE FROM sensor_samples") for call in calls)
    assert any(str(call[0]).startswith("DELETE FROM wifi_clients") for call in calls)
    assert store.delete("MISSING") is False
