#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""اختبار اختيار عميل SNMP: v2c افتراضياً وv3 عند تفعيله، ودوال TOTP."""
import importlib.util
import os
import pathlib
import sys
import tempfile

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
TMP = pathlib.Path(tempfile.mkdtemp(prefix="nabd-v3-"))
os.environ["NABD_HOME"] = str(TMP)
for key in ("NABD_SNMP_V3_USER", "NABD_SNMP_V3_AUTH_PASSWORD",
            "NABD_SNMP_V3_PRIV_PASSWORD"):
    os.environ.pop(key, None)
sys.path.insert(0, str(ROOT))

cfg = yaml.safe_load((ROOT / "config.example.yaml").read_text(encoding="utf-8"))
cfg["database"] = {"driver": "sqlite", "sqlite_path": "a.db",
                   "backup": {"dir": "backups", "enabled": False}}
cfg["snmp"]["enabled"] = False
cfg["metrics"]["enabled"] = False
cfg["dashboard"]["password"] = ""
(TMP / "config.yaml").write_text(yaml.safe_dump(cfg, allow_unicode=True), encoding="utf-8")
(TMP / "devices.csv").write_text("name,ip,kind\nR1,192.0.2.1,router\n", encoding="utf-8")

spec = importlib.util.spec_from_file_location("nabd_v3_check", ROOT / "nabd.py")
nabd = importlib.util.module_from_spec(spec)
sys.modules["nabd_v3_check"] = nabd
spec.loader.exec_module(nabd)
nabd.bootstrap()


def check_v2c_default():
    client = nabd._make_snmp_client({"ip": "192.0.2.1"})
    assert client.__class__.__name__ == "SNMPClient", client.__class__.__name__
    print("OK: v2c by default")


def check_v3_enabled():
    nabd.SNMP["v3"] = {"enabled": True, "user": "monitor", "auth_password": "a",
                       "priv_password": "p", "auth_protocol": "sha",
                       "priv_protocol": "aes128", "security_level": "authPriv"}
    try:
        from snmpv3 import AVAILABLE
        if AVAILABLE:
            client = nabd._make_snmp_client({"ip": "192.0.2.1"})
            assert client.__class__.__name__ == "SNMPv3Client", client.__class__.__name__
            print("OK: v3 selected when enabled")
        else:
            try:
                nabd._make_snmp_client({"ip": "192.0.2.1"})
                raise AssertionError("متوقع خطأ واضح عند غياب pysnmp")
            except AssertionError:
                raise
            except Exception as e:
                assert "pysnmp" in str(e), e
                print("OK: clear error without pysnmp")
    finally:
        nabd.SNMP["v3"] = {}


def check_device_community_wins():
    nabd.SNMP["v3"] = {"enabled": True, "user": "monitor"}
    try:
        client = nabd._make_snmp_client({"ip": "192.0.2.1",
                                         "snmp_community": "private-comm"})
        assert client.__class__.__name__ == "SNMPClient", client.__class__.__name__
        print("OK: per-device community keeps v2c")
    finally:
        nabd.SNMP["v3"] = {}


def check_totp_helpers():
    secret = "JBSWY3DPEHPK3PXP"
    # داخل نفس النافذة الزمنية (30 ثانية) يتكرر الرمز، وبين نافذتين يختلف
    assert nabd.totp_code(secret, at=0) == nabd.totp_code(secret, at=5)
    assert nabd.totp_code(secret, at=0) != nabd.totp_code(secret, at=30)
    assert nabd.totp_verify(secret, nabd.totp_code(secret))
    assert not nabd.totp_verify(secret, "000000") or nabd.totp_code(secret) == "000000"
    print("OK: TOTP helpers")


if __name__ == "__main__":
    check_v2c_default()
    check_v3_enabled()
    check_device_community_wins()
    check_totp_helpers()
    print("OK")
