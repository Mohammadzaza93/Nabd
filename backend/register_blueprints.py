# -*- coding: utf-8 -*-
# ruff: noqa: F821 -- الأسماء الحرة تُحلّ من فضاء أسماء nabd المحقون وقت التنفيذ
"""تسجيل كل مسارات API (Blueprints) مع حقن تبعياتها صراحة.

انتقلت من nabd.py (تقسيم الملفات الكبيرة). تُنفَّذ شيفرتها بفضاء أسماء
nabd نفسه عبر configure(namespace=...) حتى تلتقط اللامبدات الحالة الحية.
"""
import types

_NAMESPACE = None


def configure(*, namespace):
    global _NAMESPACE
    _NAMESPACE = namespace

def _bind(impl):
    """يربط شيفرة التنفيذ بفضاء أسماء nabd مع الحفاظ على القيم الافتراضية."""
    fn = types.FunctionType(impl.__code__, _NAMESPACE(), impl.__name__,
                            impl.__defaults__)
    fn.__kwdefaults__ = impl.__kwdefaults__
    return fn



def _register_nabd_blueprints(app, runtime=None):
    fn = _bind(_register_nabd_blueprints_impl)
    return fn(app, runtime)


def _register_nabd_blueprints_impl(app, runtime=None):
    """Register all current Nabd Blueprints with explicit injected dependencies.

    App factory boundary; no routes are added/removed. Order preserves current
    registration order; `devices` is appended after core Blueprints.
    """
    register_security(app, db_exec, auth, _write_guard, SAMPLE_RANGES, log,
                      on_token_change=lambda: TOKEN_ROLES.clear())

    register_maintenance(app, db_exec=db_exec, guard=_write_guard, as_int=_as_int,
                         device_get=_device_snapshot, set_maintenance=set_maintenance,
                         log_event=log_event, log=log, bump_status=bump_status,
                         sched_done=MAINT_SCHED_DONE,
                         scope_names=maintenance_scope_names,
                         apply_schedules=apply_maintenance_schedules,
                         recompute=recompute_maintenance)

    register_infra(app, devices_snapshot=_devices_snapshot,
                   states_snapshot=_states_snapshot,
                   snmp_enabled=lambda: RUNTIME.get_snmp_on(), infra_types=INFRA_TYPES)

    register_alerts(app, active_alerts=active_alerts, ack_alert=ack_alert,
                    bump_status=bump_status, ack_statuses=ACK_STATUSES,
                    status_wait=_status_wait, guard=_write_guard,
                    problems_snapshot=_problems_snapshot)

    register_database(app, dbm=DBM, version=VERSION, guard=_write_guard, as_int=_as_int,
                      config_snapshot=_config_snapshot,
                      normalize_config=_normalize_config,
                      save_and_apply=_save_and_apply, log_event=log_event, log=log)

    from backend.api.config_backup import register as register_config_backup
    register_config_backup(app, guard=_write_guard, run_backup=run_config_backups,
                           list_backups=list_config_backups, get_diff=get_config_backup_diff,
                           get_file=get_config_backup_file, status_get=config_backup_status)

    from backend.api.expiry import register as register_expiry
    register_expiry(app, guard=_write_guard, status_get=expiry_monitor_status, run_check=check_expiry_monitor)

    from backend.api.topology import register as register_topology
    register_topology(app, guard=_write_guard, discover=topology_discover, apply_links=topology_apply_links, status_get=topology_status)

    from backend.api.agents import register as register_agents
    register_agents(app, ingest=agent_ingest, status_get=agents_status, make_config=agent_make_config,
                    guard=_write_guard, get_config=agent_get_config, host_metrics_get=agents_host_metrics)

    from backend.api.devices import register as register_devices
    register_devices(app, db_exec=db_exec, add_device=add_device,
                     delete_device=delete_device, update_device=update_device,
                     write_guard=_write_guard, log_event=log_event, log=log,
                     bump_status=bump_status, lock=LOCK, devs=DEVS)

    register_observability(
        app, db_exec=db_exec, LOCK=LOCK, DEVS=DEVS, NET=NET, RUNTIME=RUNTIME,
        DBM=DBM, STARTED_AT=STARTED_AT, VERSION=VERSION, LAST_CYCLE=LAST_CYCLE,
        SAMPLE_RANGES=SAMPLE_RANGES, COLLECTOR_SERVICE=COLLECTOR_SERVICE,
        maintenance_map=maintenance_map, snmp_summary=snmp_summary,
        snmp_candidates=snmp_candidates, alert_counts=alert_counts,
        active_alerts=active_alerts, metrics_series=metrics_series,
        sla_report=sla_report, smart_summary=smart_summary, fmt_dur=fmt_dur,
        collector_payload=collector_payload,
        get_interval=lambda: RUNTIME.get_interval(), get_live_seconds=lambda: RUNTIME.get_live_seconds(),
        get_workers=lambda: RUNTIME.get_workers(), get_snmp_on=lambda: RUNTIME.get_snmp_on(),
        get_dash_pw=lambda: RUNTIME.get_dash_pw(), get_ping_tracker=lambda: PING_TRACKER,
        page=lambda: PAGE, get_publisher=lambda: COLLECTOR_PUBLISHER,
        get_basic_auth_enabled=lambda: RUNTIME.get_basic_auth_enabled(),
        get_tls_active=lambda: RUNTIME.get_tls_active(),
        get_mfa_secret=lambda: RUNTIME.get_mfa_secret(),
        mfa_secret_from_env=lambda: bool(os.environ.get("NABD_MFA_SECRET")),
        service_quality_get=lambda: SERVICE_QUALITY_STATE.get("items") or [],
        get_report_branding=lambda: (CFG.get("reports") or {}),
        maybe_send_scheduled_report=maybe_send_scheduled_report,
        report_html_fn=_report_html,
        get_language=lambda: language_from_config(CFG),
        write_guard=_write_guard)

    register_otel(app, guard=_write_guard)
    register_cep(app, guard=_write_guard, get_engine=lambda: _ensure_cep_engine())

    register_auth_routes(
        app, AUTH_FAILS=AUTH_FAILS, AUTH_FAIL_LOCK=AUTH_FAIL_LOCK,
        SESSIONS=SESSIONS, MFA_PENDING=MFA_PENDING, CFG=CFG,
        CFG_LOCK=CFG_LOCK, _audit_login=_audit_login,
        _blocked_reply=_blocked_reply, _record_failure=_record_failure,
        _session_cookie=_session_cookie, _csrf_cookie=_csrf_cookie,
        _write_guard=_write_guard,
        totp_verify=totp_verify, apply_runtime_config=apply_runtime_config,
        save_config_file=save_config_file,
        migrate_password=_migrate_password_hash,
        get_dash_pw=lambda: RUNTIME.get_dash_pw(), get_viewer_pw=lambda: RUNTIME.get_viewer_pw(),
        get_operator_pw=lambda: RUNTIME.get_operator_pw(), get_mfa_secret=lambda: RUNTIME.get_mfa_secret(),
        device_count=lambda: len(DEVS), log=log,
        users_path=os.path.join(BASE, "users.json"))

    register_events(app, db_exec=db_exec, log=log, _write_guard=_write_guard,
                    SAMPLE_RANGES=SAMPLE_RANGES,
                    get_language=lambda: language_from_config(CFG))

    register_clients(app, DEVS=DEVS, LOCK=LOCK, RUNTIME=RUNTIME,
                     WIFI_LOCK=WIFI_LOCK, mac_directory=mac_directory,
                     mac_labels=mac_labels, norm_mac=norm_mac, db_exec=db_exec,
                     log=log, _write_guard=_write_guard, LEFT_AFTER=LEFT_AFTER,
                     get_snmp=lambda: SNMP, get_snmp_on=lambda: RUNTIME.get_snmp_on())

    register_meta(app, get_version=lambda: VERSION)
    register_demo(app)
    register_prefs(app, _write_guard=_write_guard,
                   prefs_path=os.path.join(BASE, "prefs.json"))
    register_users(app, _write_guard=_write_guard,
                   users_path=os.path.join(BASE, "users.json"))
    register_passkeys(app, _write_guard=_write_guard,
                      users_path=os.path.join(BASE, "users.json"),
                      SESSIONS=SESSIONS, _session_cookie=_session_cookie,
                      _csrf_cookie=_csrf_cookie)
    register_webpush(app, _write_guard=_write_guard,
                     get_webpush=lambda: WEBPUSH, now_str=now_str)
    register_notify(app, _write_guard=_write_guard, now_str=now_str,
                    tg_send=tg_send, webhook_ready=webhook_ready,
                    webhook_send=webhook_send, email_send=email_send,
                    chat_send=chat_send,
                    get_chats=lambda: RUNTIME.chats, get_tg_on=lambda: RUNTIME.get_tg_on(),
                    get_token=lambda: TOKEN, get_email=lambda: EMAIL)

    register_scan(app, _write_guard=_write_guard,
                  start_scan_async=lambda *a, **k: start_scan_async(*a, **k),
                  add_scan_candidates=lambda *a, **k: add_scan_candidates(*a, **k),
                  log_event=log_event, notify=notify, log=log,
                  bump_status=bump_status, _discover_missing=_discover_missing,
                  run_discovery=lambda *a, **k: run_discovery(*a, **k),
                  SCAN_LOCK=SCAN_LOCK, SCAN_STATE=SCAN_STATE,
                  DISCOVER_LOCK=DISCOVER_LOCK, get_disc_on=lambda: RUNTIME.get_disc_on())

    register_snmp(app, DEVS=DEVS, LOCK=LOCK, RUNTIME=RUNTIME, SYS_OIDS=SYS_OIDS,
                  SAMPLE_RANGES=SAMPLE_RANGES, db_exec=db_exec, log=log,
                  _write_guard=_write_guard, ping=ping, poll_device=poll_device,
                  poll_all=poll_all, snmp_history=snmp_history,
                  snmp_snapshot=snmp_snapshot, valid_ip=lambda: valid_ip,
                  _detect_vendor=_detect_vendor, _num=_num, _read_cpu=_read_cpu,
                  _read_interfaces=_read_interfaces, _read_memory=_read_memory,
                  _read_optical=_read_optical, _read_wifi=_read_wifi,
                  _snmp_credentials=_snmp_credentials,
                  check_ports=lambda *a, **k: check_ports(*a, **k),
                  SNMPClient=SNMPClient, SNMPError=SNMPError,
                  get_snmp=lambda: SNMP, get_snmp_on=lambda: RUNTIME.get_snmp_on())

    register_tools(app, devices=DEVS, lock=LOCK, write_guard=_write_guard,
                   config_snapshot=_config_snapshot,
                   get_dash_pw=lambda: RUNTIME.get_dash_pw(), log=log)

    register_settings(
        app, CFG=CFG, CFG_LOCK=CFG_LOCK, RUNTIME=RUNTIME, VERSION=VERSION,
        _write_guard=_write_guard, bump_status=bump_status, log=log,
        valid_ip=lambda: valid_ip, notif_on=notif_on, webhook_ready=webhook_ready,
        apply_runtime_config=apply_runtime_config,
        save_config_file=save_config_file,
        _effective_subnets=lambda *a, **k: _effective_subnets(*a, **k),
        subnet_prefix=lambda *a, **k: subnet_prefix(*a, **k),
        _valid_subnet=lambda *a, **k: _valid_subnet(*a, **k),
        get_auth_block_seconds=lambda: RUNTIME.get_auth_block_seconds(),
        get_auth_max_fails=lambda: RUNTIME.get_auth_max_fails(),
        get_chats=lambda: RUNTIME.chats, get_dash_host=lambda: RUNTIME.get_dash_host(),
        get_dash_port=lambda: RUNTIME.get_dash_port(), get_dash_pw=lambda: RUNTIME.get_dash_pw(),
        get_disc_on=lambda: RUNTIME.get_disc_on(),
        get_events_keep_days=lambda: RUNTIME.get_events_keep_days(),
        get_hb_hour=lambda: RUNTIME.get_hb_hour(), get_interval=lambda: RUNTIME.get_interval(),
        get_live_seconds=lambda: RUNTIME.get_live_seconds(),
        get_mfa_secret=lambda: RUNTIME.get_mfa_secret(),
        get_operator_pw=lambda: OPERATOR_PW,
        get_probe_timeout=lambda: RUNTIME.get_probe_timeout(),
        get_tg_on=lambda: RUNTIME.get_tg_on(), get_thresh=lambda: RUNTIME.get_thresh(),
        get_token_ok=lambda: TOKEN_OK, get_viewer_pw=lambda: VIEWER_PW,
        get_workers=lambda: WORKERS,
        get_basic_auth_enabled=lambda: BASIC_AUTH_ENABLED)

    register_insights(
        app, devices_snapshot=_devices_snapshot,
        alerts_snapshot=lambda: (active_alerts() or {}).get("alerts") or [],
        diagnose=diagnose)
