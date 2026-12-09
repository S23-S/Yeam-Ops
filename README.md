# Yeam Ops

[![CI](https://github.com/S23-S/Yeam-Ops/actions/workflows/ci.yml/badge.svg)](https://github.com/S23-S/Yeam-Ops/actions/workflows/ci.yml)

**A lightweight SOC platform on top of Wazuh.** Yeam Ops turns raw SIEM alerts into a working Security Operations
Center: automatic detection and case creation, SOAR-style response, threat intelligence, investigation tools and
SOC performance metrics, in one bilingual (English / ខ្មែរ) dashboard for multiple clients.

> Built as a learning lab project: Wazuh 4.14 (single-node Docker) + Shuffle SOAR + AbuseIPDB + a FastAPI / vanilla JS dashboard.

---

## Features

### Monitor
- **Overview**: severity KPIs, severity mix, alerts per hour, live alert queue, machine status, quick IP reputation check.
- **Alerts**: triage (acknowledge / false positive / escalate), grouping of similar alerts, suppression rules, bulk actions,
  AbuseIPDB reputation on every public source IP.
- **Cases**: decision queues (*Needs decision / Auto-contained / Investigating / Closed*), timeline, notes, assignment,
  SLA countdown, playbook checklist, bulk close.
- **Analytics**: alert trends, authentication activity, top attackers and targets, MITRE ATT&CK heatmap.
- **Hunt**: search alerts by IP, user, file, hash, rule or free text across 1–90 days, with facets; turn results into a case.
- **Vulnerabilities**: CVEs from the Wazuh vulnerability detector, ranked "patch these first", remediation cases.
- **File integrity**: one critical-file baseline for every machine (accounts, sudo, SSH keys, cron, services, hosts,
  scheduled tasks, startup), recent changes with diffs.
- **Machines**: agent status, posture, maintenance windows, approval of new machines.
- **Reports**: printable client security report and a daily Telegram digest.

### Detect and respond (automation)
- **Detection engine** (every 30 s): 10 rules: critical alert, brute force, login after failures, security tool disabled,
  privilege change, known malicious IP, **threat-intel match**, **suspicious process (Sysmon)**, critical file changed,
  machine offline. Each rule has editable thresholds, severity and response.
- **Correlation**: one case per attacker IP, and host-level changes on the same machine within 2 h join one incident.
  False-positive memory, maintenance windows and expected agent restarts keep noise down.
- **SOAR playbook** for every new case: auto-assign (rotation / on-call), Telegram alert, optional Shuffle webhook, and
  containment: **auto-block** or **recommend block** of the source IP through Wazuh active response
  (Linux `firewall-drop`, Windows `netsh`), with an allowlist. Own machines and private IPs are never blocked automatically.
- **Threat intelligence**: abuse.ch Feodo Tracker, Emerging Threats and abuse.ch ThreatFox (IPs, domains, file hashes),
  refreshed every 6 h. Matched in Yeam against every alert and **inside Wazuh** (CDB lists + rules) against raw Sysmon
  network and DNS events.

### Investigate
- **Entity pages**: click any IP, machine or user anywhere to see its activity over time, related machines / users / IPs,
  what it triggered, cases, reputation, threat-intel status and blocks.
- **Playbooks**: a checklist per case type (brute force, account compromise, threat-intel match, suspicious process...).
  Every tick is written to the case timeline.

### Measure (SOC performance)
- **SLA per severity** (acknowledge / resolve targets, editable) with on-track / at-risk / breached state on every case and
  **Telegram escalation** at 80 % and on breach.
- **Performance page**: MTTD / MTTA / MTTR, SLA compliance by severity, cases opened vs closed, **false-positive rate per
  detection rule** with tuning advice, analyst workload.

### Platform
- Multi-client (MSSP style): clients are Wazuh agent groups; analysts only see their clients; client accounts get a redacted view.
- Roles: admin, analyst, client. **Required 2FA (TOTP)** for staff, encrypted 2FA secrets, audit log, login rate limiting.
- Telegram bot: alerts, case escalations, daily digest, account linking.
- HTTPS via Caddy, strict Content Security Policy, session idle timeout.
- Nightly encrypted backups (with off-machine copy), watchdog with 13 health checks, data retention policies.
- English and Khmer UI, dark and light themes.

---

## Architecture

```mermaid
flowchart LR
  subgraph Endpoints
    A1[Windows agents]:::e
    A2[Linux agents]:::e
  end
  A1 & A2 -->|logs, FIM, Sysmon| WM[Wazuh manager]
  WM --> WI[(Wazuh indexer)]
  subgraph Yeam Ops
    API[FastAPI dashboard API<br/>yeam-api]
    EN[Enricher + detection engine<br/>yeam-enrich]
    NT[Telegram notifier<br/>yeam-notify]
    DB[(SQLite)]
  end
  WI -->|alerts| API & EN
  EN -->|cases, SLA, intel| DB
  API <--> DB
  EN -->|IP lookups| SH[Shuffle SOAR] --> AB[AbuseIPDB]
  SH -->|callback| API
  EN -->|active response: block IP<br/>CDB intel lists| WM
  EN & NT -->|alerts, digest| TG[Telegram]
  Feeds[abuse.ch / Emerging Threats] --> EN
  Browser -->|HTTPS :8443| Caddy --> API
  classDef e fill:#eef,stroke:#88a
```

| Service | What it does |
|---|---|
| `yeam-api` | FastAPI app on `127.0.0.1:8001`, serves the dashboard at `/app/` |
| `yeam-enrich` | Every 30 s: IP reputation lookups, FIM baseline reconcile, threat-intel refresh, detection engine, SLA watch |
| `yeam-notify` | Telegram bot and daily digest |
| `yeam-backup.timer` | Nightly backup (14 days kept, encrypted copy for off-machine pull) |
| `yeam-watchdog.timer` | Health checks every 5 min, Telegram to admins on failure |
| `yeam-maintenance.timer` | Weekly housekeeping (old raw logs, Shuffle job containers) |
| Caddy | HTTPS on `:8443` (internal CA), `:8000` redirects |

---

## Quick start

Requirements: Ubuntu 22.04+/24.04, Python 3.12, Docker with the
[Wazuh single-node deployment](https://documentation.wazuh.com/current/deployment-options/docker/wazuh-container.html),
optionally Shuffle (for AbuseIPDB lookups) and a Telegram bot.

```bash
git clone https://github.com/S23-S/Yeam-Ops.git
cd Yeam-Ops/backend
python3 -m venv venv && ./venv/bin/pip install -r requirements.txt
cp .env.example .env          # then fill in the values (see below)
./venv/bin/uvicorn main:app --host 127.0.0.1 --port 8001
```

Production setup (systemd + Caddy): copy the units from `infra/` to `/etc/systemd/system/`, the `Caddyfile` to
`/etc/caddy/`, then `systemctl enable --now yeam-api yeam-enrich yeam-notify yeam-backup.timer yeam-watchdog.timer yeam-maintenance.timer`.

Containment needs the active-response commands in the Wazuh manager config: see `infra/wazuh-active-response.xml`.
Threat-intel matching inside Wazuh needs two `<list>` lines in the manager `<ruleset>`: see [docs/DETECTION.md](docs/DETECTION.md).

### Configuration (`backend/.env`)

| Variable | Purpose |
|---|---|
| `WAZUH_API_URL`, `WAZUH_API_USER`, `WAZUH_API_PASSWORD`, `WAZUH_API_CA` | Wazuh manager API (and its CA for TLS verification) |
| `WAZUH_INDEXER_URL`, `INDEXER_USER`, `INDEXER_PASSWORD`, `WAZUH_INDEXER_CA` | Wazuh indexer (OpenSearch) |
| `WAZUH_ENROLL_PASSWORD` | Agent enrollment password shown in the "add machine" wizard |
| `JWT_SECRET` | Session token signing key (long random string) |
| `YEAM_DATA_KEY` | Fernet key that encrypts 2FA secrets at rest |
| `SHUFFLE_LOOKUP_WEBHOOK`, `SHUFFLE_CALLBACK_SECRET`, `YEAM_API_URL` | Shuffle → AbuseIPDB lookup workflow and its callback |
| `SHUFFLE_CASE_WEBHOOK` | *(optional)* send new cases to a Shuffle workflow |
| `TELEGRAM_BOT_TOKEN` | *(optional)* Telegram alerts and digest |
| `ABUSECH_AUTH_KEY` | *(optional)* free key from [auth.abuse.ch](https://auth.abuse.ch/) to enable ThreatFox |
| `BACKUP_PASSPHRASE` | Encrypts the off-machine backup copy |

Never commit `.env`, `*.db`, certificates or backups. They are ignored by git.

---

## Usage tips

- **Add a client**: Admin → Users → *Add client*: creates the Wazuh group and shows the agent install command.
- **Tune noise**: Performance → *Detection rule quality* shows which rule produces false positives; adjust it in
  Admin → Automation, or add a suppression from the alert.
- **Planned work**: put a machine in maintenance (Machines page) so installs and updates don't open cases.
- **Sysmon (optional)**: for process / network / DNS visibility on Windows run `infra/sysmon/install-sysmon.ps1` in an
  elevated PowerShell. Collection is already configured by the agent baseline.
- **Reset someone's 2FA**: Admin → Users, or on the server `./venv/bin/python manage.py reset-2fa <user>`.

---

## Development

```bash
cd backend
pip install -r requirements-dev.txt
python -m pytest -q tests          # 50 tests: detection, containment, SLA, intel, playbooks, entities, login security, API
for f in static/*.js; do node --check "$f"; done
```

Tests use a throwaway database and fake Wazuh responses, so they never touch real data. GitHub Actions runs them on every push.

The dashboard is dependency-free vanilla JS (`backend/static/`) under a strict CSP: no inline scripts or styles,
self-hosted fonts (Inter, Kantumruy Pro).

## Project structure

```
backend/
  main.py            app, login, sessions, routers
  auth.py, security.py   roles, JWT, 2FA, rate limiting
  soc.py             triage, suppressions, cases, SLA state
  detect.py          detection engine and automation settings
  respond.py         containment (Wazuh active response)
  intel.py           threat-intel feeds, Wazuh CDB sync
  entity.py          entity investigation
  playbooks.py       case checklists
  metrics.py         SOC performance and SLA escalation
  insights.py        analytics, vulnerabilities, FIM, hunting
  reports.py, notifier.py   reports, Telegram, daily digest
  enricher.py        background worker (yeam-enrich)
  backup.py, watchdog.py, retention.py, manage.py   operations
  static/            dashboard (HTML, CSS, JS, fonts)
  tests/             pytest suite
infra/               systemd units, Caddyfile, Wazuh active response, Sysmon installer
docs/                DETECTION.md (rules, intel, Sysmon, SLA), RESTORE.md (backup and restore)
```

## Documentation
- [docs/DETECTION.md](docs/DETECTION.md): detection rules, threat intel, Sysmon, investigation, SLA
- [docs/RESTORE.md](docs/RESTORE.md): backups and how to restore
