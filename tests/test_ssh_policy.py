import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from backend.services.ssh_policy import (
    SSHPolicyError,
    configure_paramiko,
    resolve_policy,
    system_ssh_args,
    validate_policy,
)


class FakeParamiko:
    class RejectPolicy:
        def __init__(self):
            self.kind = "reject"

    class AutoAddPolicy:
        def __init__(self):
            self.kind = "auto"


class FakeClient:
    def __init__(self):
        self.loaded = []
        self.policy = None
        self.system = False

    def load_host_keys(self, path):
        self.loaded.append(path)

    def load_system_host_keys(self):
        self.system = True

    def set_missing_host_key_policy(self, policy):
        self.policy = policy


def test_resolve_defaults_to_strict():
    policy = resolve_policy({})
    assert policy.strict is True
    assert policy.verify_keys is True
    assert policy.port == 22


def test_validate_strict_requires_known_hosts(tmp_path):
    policy = resolve_policy({})
    with pytest.raises(SSHPolicyError):
        validate_policy(policy)

    kh = tmp_path / "known_hosts"
    kh.write_text("host ssh-rsa AAAA\n", encoding="utf-8")
    policy = resolve_policy({"known_hosts": str(kh)})
    assert validate_policy(policy) is True


def test_allow_insecure_explicitly_disables_verification():
    policy = resolve_policy({"allow_insecure_host_key": True})
    assert policy.verify_keys is False
    assert validate_policy(policy) is True


def test_configure_paramiko_uses_reject_for_strict(tmp_path):
    kh = tmp_path / "known_hosts"
    kh.write_text("x", encoding="utf-8")
    policy = resolve_policy({"known_hosts": str(kh)})
    client = FakeClient()
    configure_paramiko(client, policy, FakeParamiko)
    assert client.loaded == [str(kh)]
    assert client.policy.kind == "reject"


def test_configure_paramiko_uses_auto_when_insecure():
    policy = resolve_policy({"strict_host_key": False})
    client = FakeClient()
    configure_paramiko(client, policy, FakeParamiko)
    assert client.policy.kind == "auto"
    assert client.loaded == []


def test_system_ssh_args_match_policy(tmp_path):
    kh = tmp_path / "known_hosts"
    kh.write_text("x", encoding="utf-8")
    strict = system_ssh_args(resolve_policy({"known_hosts": str(kh)}))
    assert "StrictHostKeyChecking=yes" in strict
    assert any(a.startswith("UserKnownHostsFile=") for a in strict)

    insecure = system_ssh_args(resolve_policy({"strict_host_key": False}))
    assert "StrictHostKeyChecking=no" in insecure
