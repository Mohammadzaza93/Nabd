# -*- coding: utf-8 -*-
"""Demo mode seeding."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from backend.services.demo import DEMO_DEVICES, seed_demo  # noqa: E402


def test_seed_only_when_empty():
    added = []
    assert seed_demo(added.append, []) == len(DEMO_DEVICES)
    assert added[0]["kind"] == "router"
    # parents reference earlier devices so topology renders immediately
    names = [d["name"] for d in DEMO_DEVICES]
    for device in DEMO_DEVICES:
        if device.get("parent"):
            assert names.index(device["parent"]) < names.index(device["name"])
    assert seed_demo(added.append, ["existing"]) == 0
