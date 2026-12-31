# Nabd — Network Monitoring

An Arabic-first network monitoring dashboard (Flask + SQLite/PostgreSQL) with
device dependency tracking, SNMP polling, outage diagnosis, SLA reports,
Telegram/Email/Webhook/Slack/Teams alerts, a PWA frontend, RBAC (admin /
operator / viewer), MFA (TOTP) and API tokens.

## Features
- Periodic ping + TCP probes with failure thresholds and dependency awareness
- SNMP v1/v2c: interfaces, traffic, CPU/RAM, SFP optics, sensors, AP clients
- Root-cause diagnosis with a numeric confidence score and user feedback
- Incidents, events log, audit log, weekly maintenance windows
- SLA reports with MTTR/MTBF, CSV/HTML export (PDF via print)
- Prometheus `/metrics` endpoint for Grafana
- Smart 24h/7d summaries with a daily Telegram heartbeat
- Alerts: Telegram, Email (SMTP), generic Webhook (HMAC-signed), Slack, Teams
- Backups: local rotation, external folder sync (SMB), restore test
- Dashboards: dark/light, saved filters, widget customization, installable PWA
- Bilingual UI: Arabic (RTL, default) / English (LTR) toggle on every page,
  remembered in the browser (`?lang=en` / `?lang=ar` also work), plus a
  server language (`language: ar|en`) for alerts, reports and CSV export

## Quick start
```bash
pip install -r requirements.txt
cp config.example.yaml config.yaml
python nabd.py
```
Open `http://127.0.0.1:8080`. Set `dashboard.password` before exposing it on a LAN.

Docker: see `docker-compose.yml` (PostgreSQL) and `docker-compose.sqlite.yml`.

## Security notes
- Never use SNMP community `public` in production; prefer SNMPv3 where supported.
- Do not use `sslmode=disable` for a remote PostgreSQL; default is now `prefer`.
- Put the dashboard behind a TLS reverse proxy if it must leave the LAN.
- Use API tokens with least privilege instead of sharing the dashboard password.
- See [SECURITY.md](SECURITY.md) to report vulnerabilities.

## Data sources
SNMP v1/v2c today; RouterOS API, UniFi Controller API and SNMPv3 are on the
roadmap (see [ROADMAP.md](ROADMAP.md)).

## Contributing
See [CONTRIBUTING.md](CONTRIBUTING.md). The main documentation is in Arabic:
[README.md](README.md).

## License
MIT — see [LICENSE](LICENSE).
