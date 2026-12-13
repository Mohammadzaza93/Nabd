import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from backend.services.poe_inventory import (
    normalize_ports,
    parse_routeros_poe_ports,
    trusted_ports,
    verify_poe_port,
)

ROUTEROS_POE = """
Flags: X - disabled, I - inactive
 0   name="ether1" poe-out=auto-on poe-priority=low
 1   name="ether2" poe-out=off
 2 X name="ether3" poe-out=auto-on
 3   name="sfp-sfpplus1"
"""

ROUTEROS_DETAIL = """
 0 name="ether1" poe-out=auto-on
   poe-priority=low
 1 name="ether2" poe-out=off
"""


def test_normalize_ports_filters_and_sorts():
    assert normalize_ports("ether2, ether1 ,, bad port!, ether1") == ["ether1", "ether2"]
    assert normalize_ports(["ether10", "ether2"]) == ["ether10", "ether2"]
    assert normalize_ports(None) == []


def test_parse_routeros_poe_ports_terse_and_detail():
    terse = parse_routeros_poe_ports(ROUTEROS_POE)
    assert terse["ether1"] == "auto-on"
    assert terse["ether2"] == "off"
    assert terse["ether3"] == "auto-on"
    # A non-PoE interface without poe-out is not advertised.
    assert "sfp-sfpplus1" not in terse

    detail = parse_routeros_poe_ports(ROUTEROS_DETAIL)
    assert detail == {"ether1": "auto-on", "ether2": "off"}


def test_verify_trusted_inventory_member_and_mismatch():
    parent = {"poe_ports": ["ether1", "ether2"]}
    ok = verify_poe_port(parent, "ether1", {})
    assert ok["ok"] and ok["source"] == "trusted"
    bad = verify_poe_port(parent, "ether9", {})
    assert not bad["ok"] and bad["source"] == "trusted"


def test_verify_live_query_proves_capability():
    parent = {"ip": "192.0.2.10"}
    ok = verify_poe_port(parent, "ether1", {}, live_query=lambda: ROUTEROS_POE)
    assert ok["ok"] and ok["source"] == "live"
    # Port exists but PoE is explicitly off -> not proven capable.
    off = verify_poe_port(parent, "ether2", {}, live_query=lambda: ROUTEROS_POE)
    assert not off["ok"] and "capability" in off["reason"]
    missing = verify_poe_port(parent, "ether9", {}, live_query=lambda: ROUTEROS_POE)
    assert not missing["ok"]


def test_verify_fails_closed_without_source_or_on_query_error():
    parent = {"ip": "192.0.2.10"}
    none = verify_poe_port(parent, "ether1", {})
    assert not none["ok"] and none["source"] == "none"

    def boom():
        raise RuntimeError("ssh refused")

    failed = verify_poe_port(parent, "ether1", {}, live_query=boom)
    assert not failed["ok"] and "live query failed" in failed["reason"]


def test_explicit_override_allows_unverified():
    cfg = {"auto_remediation": {"allow_unverified_poe_port": True}}
    res = verify_poe_port({"ip": "192.0.2.10"}, "ether1", cfg)
    assert res["ok"] and res["source"] == "override"


def test_trusted_ports_accepts_csv_string():
    assert trusted_ports({"poe_ports": "ether1,ether2"}) == ["ether1", "ether2"]
    assert trusted_ports({}) == []
