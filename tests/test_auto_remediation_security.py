import os
import sys
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import nabd
from backend.services.auto_remediation import validate_parent_port, build_poe_cycle_command, evaluate_policy, RemediationError


def test_validate_parent_port_accepts_common_names():
    assert validate_parent_port('ether1') == 'ether1'
    assert validate_parent_port('sfp-sfpplus1') == 'sfp-sfpplus1'
    assert validate_parent_port('combo1') == 'combo1'
    assert validate_parent_port('ether1.10') == 'ether1.10'
    assert validate_parent_port('bridge/port1') == 'bridge/port1'


def test_validate_parent_port_rejects_injection_and_bad_chars():
    bad = [
        '', '   ', None,
        'ether1"; /system reboot; #',
        'ether1\n/system reboot',
        'ether1\r',
        'ether1;foo',
        'ether1`id`',
        'ether1$(id)',
        'ether1|id',
        'ether1&&id',
        'a' * 65,
        '../x',
        'ether 1',
        '"ether1"',
        "'ether1'",
    ]
    for v in bad:
        with pytest.raises(RemediationError):
            validate_parent_port(v)


def test_build_poe_cycle_command_uses_validated_port_only():
    cmd = build_poe_cycle_command('ether5')
    assert 'name="ether5"' in cmd
    assert 'poe-out=off' in cmd
    assert 'poe-out=auto-on' in cmd
    with pytest.raises(RemediationError):
        build_poe_cycle_command('ether1"; /system reboot; #')


def test_evaluate_policy_dry_run_and_limits():
    cfg = {'auto_remediation': {'enabled': True, 'dry_run': True}}
    d = evaluate_policy(cfg, {'cooldown_minutes': 60, 'max_per_hour': 1}, action='poe_cycle', now=1000, last_ts=None, count_last_hour=0)
    assert d.allowed is True and d.dry_run is True
    d2 = evaluate_policy(cfg, {'cooldown_minutes': 60, 'max_per_hour': 1}, action='poe_cycle', now=1000, last_ts=900, count_last_hour=1)
    assert d2.allowed is False and d2.reason in ('cooldown active', 'hourly limit reached')


def test_poe_cycle_rejects_unsafe_port_and_does_not_exec_ssh(monkeypatch):
    called = {'ssh': 0}
    def fake_ssh(*a, **k):
        called['ssh'] += 1
        return {'ok': True}
    monkeypatch.setattr(nabd, '_remediation_ssh_exec', fake_ssh)
    dev = {'name': 'Cam1', 'ip': '1.2.3.4', 'parent': 'SW1', 'parent_port': 'ether1"; /system reboot; #'}
    nabd.DEVS.clear(); nabd.DEVS['SW1'] = {'name': 'SW1', 'ip': '1.2.3.10'}
    res = nabd._remediation_poe_cycle(dev, {'auto_remediation': {'enabled': True}}, dry_run=False)
    assert res['ok'] is False
    assert res['status'] == 'REJECTED'
    assert called['ssh'] == 0


def test_poe_cycle_dry_run_does_not_exec_ssh(monkeypatch):
    called = {'ssh': 0}
    def fake_ssh(*a, **k):
        called['ssh'] += 1
        return {'ok': True}
    monkeypatch.setattr(nabd, '_remediation_ssh_exec', fake_ssh)
    nabd.DEVS.clear(); nabd.DEVS['SW1'] = {'name': 'SW1', 'ip': '1.2.3.10', 'poe_ports': ['ether5']}
    dev = {'name': 'Cam1', 'ip': '1.2.3.4', 'parent': 'SW1', 'parent_port': 'ether5'}
    res = nabd._remediation_poe_cycle(dev, {'auto_remediation': {'enabled': True, 'dry_run': True}}, dry_run=True)
    assert res['ok'] is True
    assert res['status'] == 'DRY_RUN'
    assert called['ssh'] == 0


def test_poe_cycle_rejects_unverified_port_inventory(monkeypatch):
    called = {'ssh': 0}
    monkeypatch.setattr(nabd, '_remediation_ssh_exec', lambda *a, **k: called.__setitem__('ssh', called['ssh']+1) or {'ok': True})
    nabd.DEVS.clear(); nabd.DEVS['SW1'] = {'name': 'SW1', 'ip': '1.2.3.10'}
    dev = {'name': 'Cam1', 'ip': '1.2.3.4', 'parent': 'SW1', 'parent_port': 'ether5'}
    res = nabd._remediation_poe_cycle(dev, {'auto_remediation': {'enabled': True}}, dry_run=False)
    assert res['status'] == 'REJECTED'
    assert 'inventory' in res.get('detail','').lower() or 'verified' in res.get('detail','').lower()
    assert called['ssh'] == 0


def test_poe_cycle_rejects_missing_or_mismatched_parent(monkeypatch):
    called = {'ssh': 0}
    monkeypatch.setattr(nabd, '_remediation_ssh_exec', lambda *a, **k: called.__setitem__('ssh', called['ssh']+1) or {'ok': True})
    nabd.DEVS.clear(); nabd.DEVS['SW2'] = {'name': 'SW2', 'ip': '1.2.3.10'}
    dev = {'name': 'Cam1', 'ip': '1.2.3.4', 'parent': 'SW1', 'parent_port': 'ether5'}
    res = nabd._remediation_poe_cycle(dev, {'auto_remediation': {'enabled': True}}, dry_run=False)
    assert res['status'] == 'REJECTED'
    assert called['ssh'] == 0
