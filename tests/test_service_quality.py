import importlib.util, os, pathlib, sys, tempfile, yaml
ROOT = pathlib.Path(__file__).resolve().parent.parent

def _load(tmp_name="nabd-sq-"):
    tmp = pathlib.Path(tempfile.mkdtemp(prefix=tmp_name))
    os.environ["NABD_HOME"] = str(tmp)
    cfg = yaml.safe_load((ROOT / "config.example.yaml").read_text(encoding="utf-8"))
    cfg["database"] = {"driver": "sqlite", "sqlite_path": "s.db", "backup": {"dir": "backups", "enabled": False}}
    cfg["snmp"]["enabled"] = False
    cfg["metrics"]["enabled"] = False
    cfg["dashboard"]["password"] = ""
    cfg["service_monitor"] = {
        "enabled": True, "interval_seconds": 60,
        "ping_targets": [{"name": "DNS1", "host": "1.1.1.1"}],
        "http_targets": [{"name": "Site", "url": "https://example.test"}],
        "loss_warn_pct": 20, "jitter_warn_ms": 30, "http_timeout": 2,
    }
    (tmp / "config.yaml").write_text(yaml.safe_dump(cfg, allow_unicode=True), encoding="utf-8")
    (tmp / "devices.csv").write_text("name,ip,kind\nR1,127.0.0.1,router\n", encoding="utf-8")
    name = "nabd_sq_" + tmp.name.replace("-", "_")
    spec = importlib.util.spec_from_file_location(name, ROOT / "nabd.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    mod.bootstrap(); mod.init_db(); mod.DEVS.update(mod.load_devices())
    return mod

def test_service_quality_collects_ping_and_http():
    nabd = _load()
    nabd._probe_host_loss_jitter = lambda host, count=4, timeout=1.0, port=53: (True, 12.5, 0.0, 1.2)
    nabd._http_check = lambda url, timeout=5: (True, 88.0, 200, "")
    items = nabd.check_service_quality(force=True)
    kinds = {i["kind"] for i in items}
    assert "ping" in kinds and "http" in kinds
    ping = [i for i in items if i["kind"]=="ping"][0]
    assert ping["status"] == "ok"
    assert ping["loss_pct"] == 0.0
    http = [i for i in items if i["kind"]=="http"][0]
    assert http["status_code"] == 200

def test_http_fetch_text_uses_configured_method():
    nabd = _load()
    seen = {}

    class Resp:
        status_code = 201
        encoding = "utf-8"

        def iter_content(self, chunk_size=8192):
            yield b'{"ok": true}'

        def close(self):
            pass

    def fake_request(verb, url, **kwargs):
        seen["verb"] = verb
        seen["url"] = url
        return Resp()

    original = nabd.requests.request
    nabd.requests.request = fake_request
    try:
        status, body, _ms, err = nabd._http_fetch_text(
            "https://example.test/api", timeout=2, method="post")
    finally:
        nabd.requests.request = original
    assert seen == {"verb": "POST", "url": "https://example.test/api"}
    assert status == 201 and "ok" in body and err == ""
