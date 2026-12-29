#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""اختبارات مركز حل المشاكل: وين المشكلة، شو هي، وكيف تنحل خطوة بخطوة."""
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from backend.core.problems import build_problems  # noqa: E402

NOW = 1_700_000_000.0


def dev(name, ip, eff="up", parent="", port="", group="المبنى", kind="switch"):
    return {"name": name, "ip": ip, "eff": eff, "raw": eff, "parent": parent,
            "parent_port": port, "group": group, "kind": kind, "since": NOW - 600}


def alert(kind, name, severity="warning", since=NOW - 600, detail="", message=""):
    return {"key": f"{kind}:{name}", "name": name, "ip": "192.0.2.9",
            "group": "المبنى", "severity": severity, "type": kind,
            "message": message or kind, "since": since,
            "duration": NOW - since, "detail": detail, "acked": False}


def payload(alerts, maintenance=None):
    return {"at": NOW, "alerts": alerts, "maintenance": maintenance or []}


def test_healthy_when_no_problems():
    devices = {"R1": dev("R1", "192.0.2.1", kind="router")}
    out = build_problems(payload([]), devices, net={"state": "up"},
                         now=NOW, last_check=NOW - 5)
    assert out["healthy"] is True
    assert out["problems"] == []
    assert out["counts"]["devices"] == 1
    assert out["last_check"] == NOW - 5


def test_down_parent_card_covers_children_no_child_cards():
    devices = {
        "R1": dev("R1", "192.0.2.1", kind="router"),
        "SW1": dev("SW1", "192.0.2.2", eff="down", parent="R1", port="ether2"),
        "AP1": dev("AP1", "192.0.2.3", eff="unreachable", parent="SW1", port="ether3"),
        "CAM1": dev("CAM1", "192.0.2.4", eff="unreachable", parent="SW1", port="ether4"),
    }
    # خدمة التنبيهات تكتم الأطفال خلف الأب؛ المركز يعرض بطاقة الأب فقط
    alerts = [alert("device_down", "SW1", severity="critical",
                    detail="السبب المرجّح: انقطاع الرابط | أثر الانقطاع: عزل 2 جهاز تابع")]
    diagnoses = {"SW1": {"code": "link_down", "cause": "انقطاع الرابط على المنفذ ether2",
                         "confidence": "مرتفعة", "score": 90,
                         "evidence": ["المنفذ ether2 بلا رابط"], "affected": ["AP1", "CAM1"]}}
    out = build_problems(payload(alerts), devices, diagnoses=diagnoses, now=NOW)
    assert len(out["problems"]) == 1
    p = out["problems"][0]
    assert p["where"]["name"] == "SW1"
    assert [c["name"] for c in p["where"]["chain"]] == ["SW1", "R1"]
    assert p["where"]["chain"][0]["port"] == "ether2"
    assert set(p["where"]["affected"]) == {"AP1", "CAM1"}
    assert p["what"]["cause"].startswith("انقطاع الرابط")
    assert p["what"]["confidence"] == "مرتفعة"
    assert len(p["steps"]) >= 3
    assert all(s["action"] and s["expect"] and s["if_not"] for s in p["steps"])
    assert "SW1" in p["report_text"] and "AP1" in p["report_text"]
    assert p["verify"] and p["escalate"]


def test_unreachable_points_to_parent_not_child():
    devices = {
        "SW1": dev("SW1", "192.0.2.2", eff="down"),
        "AP1": dev("AP1", "192.0.2.3", eff="unreachable", parent="SW1", port="ether3"),
    }
    out = build_problems(payload([alert("unreachable", "AP1")]), devices, now=NOW)
    p = out["problems"][0]
    assert "SW1" in p["steps"][0]["action"]
    assert "لا تصلح" in p["steps"][0]["action"]


def test_internet_down_card_and_no_duplicate_with_wan_device():
    devices = {"R1": dev("R1", "192.0.2.1", kind="router")}
    net = {"state": "down", "down_at": NOW - 900, "probes": 3, "probes_up": 0}
    out = build_problems(payload([]), devices, net=net, now=NOW)
    assert len(out["problems"]) == 1
    p = out["problems"][0]
    assert p["type"] == "internet_down" and p["severity"] == "critical"
    assert any("مزود الخدمة" in s["action"] for s in p["steps"])
    assert "0 من 3" in p["what"]["evidence"][0]

    devices["WAN"] = dev("WAN", "198.51.100.1", eff="down", kind="internet")
    out2 = build_problems(
        payload([alert("device_down", "WAN", severity="critical")]),
        devices, net=net, now=NOW,
        diagnoses={"WAN": {"code": "wan", "cause": "انقطاع لدى المزود",
                           "confidence": "متوسطة", "evidence": [], "affected": []}})
    assert [p["type"] for p in out2["problems"]] == ["device_down"]


def test_snmp_down_and_weak_clients_grouped_by_ap():
    devices = {
        "SW1": dev("SW1", "192.0.2.2"),
        "AP1": dev("AP1", "192.0.2.3", kind="wifi"),
        "AP2": dev("AP2", "192.0.2.4", eff="down", kind="wifi"),
    }
    states = {"SW1": {"ok": False, "at": NOW - 120, "error": "timeout"},
              "AP2": {"ok": False, "at": NOW - 120, "error": "timeout"}}
    weak = [
        {"ap": "AP1", "mac": "aa:bb:cc:00:00:01", "ip": "192.0.2.50",
         "name": "هاتف", "signal": -82, "since": NOW - 300},
        {"ap": "AP1", "mac": "aa:bb:cc:00:00:02", "ip": "192.0.2.51",
         "name": "لابتوب", "signal": -79, "since": NOW - 200},
    ]
    out = build_problems(payload([]), devices, snmp_states=states,
                         weak_clients=weak, now=NOW)
    kinds = [p["type"] for p in out["problems"]]
    assert kinds.count("snmp_down") == 1          # AP2 ساقط أصلاً، لا بطاقة SNMP
    assert kinds.count("weak_client") == 1        # مجمّعة حسب نقطة الوصول
    weak_p = next(p for p in out["problems"] if p["type"] == "weak_client")
    assert set(weak_p["where"]["affected"]) == {"هاتف", "لابتوب"}
    assert any("-82" in e for e in weak_p["what"]["evidence"])


def test_each_alert_type_has_steps_verify_and_report():
    devices = {"SW1": dev("SW1", "192.0.2.2")}
    kinds = ["port_down", "high_cpu", "high_mem", "high_rtt", "sfp_low",
             "custom_sensor"]
    alerts = []
    for kind in kinds:
        a = alert(kind, "SW1", detail="تفصيل")
        if kind == "port_down":
            a["key"] = "port:SW1:ether5"
        alerts.append(a)
    out = build_problems(payload(alerts), devices, now=NOW)
    assert len(out["problems"]) == len(kinds)
    for p in out["problems"]:
        assert len(p["steps"]) >= 2, p["type"]
        assert p["verify"] and p["report_text"].startswith("تقرير مشكلة شبكة")
    port = next(p for p in out["problems"] if p["type"] == "port_down")
    assert port["where"]["parent_port"] == "ether5"
    assert "ether5" in port["steps"][0]["action"]


def test_severity_sorting_and_maintenance_skips_snmp():
    devices = {"A": dev("A", "192.0.2.2"), "B": dev("B", "192.0.2.3", eff="down")}
    alerts = [alert("high_cpu", "A", since=NOW - 3600),
              alert("device_down", "B", severity="critical", since=NOW - 60)]
    out = build_problems(payload(alerts, maintenance=[{"name": "A", "until": NOW + 60}]),
                         devices, snmp_states={"A": {"ok": False, "at": NOW}},
                         now=NOW)
    assert out["problems"][0]["severity"] == "critical"
    assert all(p["type"] != "snmp_down" for p in out["problems"])


def test_problems_api_route():
    from flask import Flask
    from backend.api.alerts import register

    app = Flask(__name__)
    register(app, active_alerts=lambda: payload([]), ack_alert=lambda *a, **k: None,
             bump_status=lambda: None, ack_statuses=set(),
             status_wait=lambda last, timeout: last, guard=lambda: None,
             problems_snapshot=lambda: build_problems(payload([]), {}, now=NOW))
    client = app.test_client()
    resp = client.get("/api/problems")
    assert resp.status_code == 200
    body = resp.get_json()
    assert body["healthy"] is True and body["problems"] == []
