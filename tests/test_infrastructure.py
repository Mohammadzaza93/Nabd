#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Tests: backend.infrastructure — config file adapter + layer dependency direction."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from backend.infrastructure import (  # noqa: E402
    load_yaml_config,
    resolve_paths,
    write_text_atomic,
)


def test_resolve_paths_uses_nabd_home(monkeypatch, tmp_path):
    monkeypatch.setenv("NABD_HOME", str(tmp_path))
    paths = resolve_paths()
    assert paths.base == tmp_path.resolve()
    assert paths.config == tmp_path / "config.yaml"
    assert paths.devices == tmp_path / "devices.csv"
    assert paths.db == tmp_path / "nabd.db"


def test_resolve_paths_explicit_base_overrides_env(monkeypatch, tmp_path):
    other = tmp_path / "other"
    monkeypatch.setenv("NABD_HOME", str(tmp_path / "env"))
    assert resolve_paths(other).base == other.resolve()


def test_load_yaml_config_accepts_dict_and_empty(tmp_path):
    p = tmp_path / "config.yaml"
    p.write_text("", encoding="utf-8")
    assert load_yaml_config(p) == {}
    p.write_text("dashboard:\n  port: 8080\n", encoding="utf-8")
    assert load_yaml_config(p) == {"dashboard": {"port": 8080}}


def test_load_yaml_config_rejects_non_dict(tmp_path):
    p = tmp_path / "config.yaml"
    p.write_text("- one\n- two\n", encoding="utf-8")
    try:
        load_yaml_config(p)
    except ValueError as e:
        assert "قاموس إعدادات" in str(e)
    else:
        raise AssertionError("ValueError not raised")


def test_write_text_atomic_replaces_and_leaves_no_tmp(tmp_path):
    p = tmp_path / "out.yaml"
    p.write_text("old\n", encoding="utf-8")
    write_text_atomic(p, "new: 1\n")
    assert p.read_text(encoding="utf-8") == "new: 1\n"
    assert not (tmp_path / "out.yaml.tmp").exists()


def test_config_reexports_infrastructure_names():
    """backend.config keeps working for callers importing the moved names."""
    from backend.config import Paths, load_yaml_config as cfg_load, resolve_paths as cfg_paths
    from backend.infrastructure import Paths as InfraPaths

    assert Paths is InfraPaths
    assert cfg_load is load_yaml_config
    assert cfg_paths is resolve_paths


def test_domain_and_application_do_not_depend_on_infrastructure():
    forbidden = ["backend.infrastructure", "backend.api", "from flask", "import flask"]
    for layer in ("domain", "application"):
        for path in (ROOT / "backend" / layer).glob("*.py"):
            source = path.read_text(encoding="utf-8")
            for token in forbidden:
                assert token not in source, f"{token!r} found in {layer}/{path.name}"


if __name__ == "__main__":
    print("Run with: python -m pytest tests/test_infrastructure.py")
