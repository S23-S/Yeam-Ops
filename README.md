<div align="center">

# Yeam Ops

**A lightweight, multi-client Security Operations Center built on Wazuh.**

Detection · Case management · SOAR response · Threat intelligence · Reporting

[![CI](https://github.com/S23-S/Yeam-Ops/actions/workflows/ci.yml/badge.svg)](https://github.com/S23-S/Yeam-Ops/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.12-3776ab)
![Wazuh](https://img.shields.io/badge/Wazuh-4.14-1f6feb)
![Shuffle](https://img.shields.io/badge/SOAR-Shuffle-7c3aed)
![UI](https://img.shields.io/badge/UI-English%20%7C%20Khmer-0ea5e9)

</div>

---

Yeam Ops turns raw Wazuh alerts into a working SOC. It detects attacks with its own correlation engine, opens and
tracks cases against SLAs, contains attackers through Wazuh active response, enriches incidents with threat
intelligence through Shuffle, and keeps analysts and clients informed on Telegram and through PDF reports. Everything
is served by one bilingual (English / ខ្មែរ) dashboard that separates clients the way a managed security provider does.

> Built as a hands-on SOC lab: Wazuh 4.14 (single-node Docker), Shuffle SOAR, FastAPI and a dependency-free JavaScript
> dashboard, running on one Ubuntu server.

## Contents

- [Highlights](#highlights)
- [How an incident flows](#how-an-incident-flows)
- [Features](#features)
- [Architecture](#architecture)
- [Getting started](#getting-started)
- [Configuration](#configuration)
- [Operating Yeam Ops](#operating-yeam-ops)
- [Security model](#security-model)
- [Development](#development)
- [Project structure](#project-structure)
- [Documentation](#documentation)

## Highlights

| | |
|---|---|
| **Detect** | 10 correlation rules run every 30 s on top of Wazuh: brute force, login after failures, privilege change, security tool disabled, threat-intel match, suspicious process (Sysmon), critical file change and more. |
| **Respond** | Every new case runs a playbook: assignment, containment (auto-block, or one-tap *Block 1h / 24h* on Telegram) and Shuffle enrichment with Shodan, VirusTotal and AlienVault OTX. |
| **Measure** | SLA targets per severity with escalation, MTTD / MTTA / MTTR, and false-positive rate per detection rule. |
| **Report** | Weekly and monthly PDF security reports on Telegram: each client receives only its own; admins receive every client plus an overview. |
| **Separate** | Clients are isolated: analysts see only their assigned clients, client users get a redacted view of their own organisation. |

## How an incident flows

```mermaid
sequenceDiagram
    autonumber
    participant E as Endpoint (Wazuh agent)
    participant W as Wazuh
    participant Y as Yeam Ops
    participant S as Shuffle
    participant T as Telegram (SOC)
    E->>W: logs, FIM, Sysmon events
    W->>Y: alerts (indexer)
    Y->>Y: detection rule matches, case opened and correlated
    Y->>T: new incident with Block 1h / Block 24h / Skip
    Y->>S: case indicators (IPs, domains, hashes)
    S->>S: Shodan InternetDB, VirusTotal, OTX
    S->>Y: verdict and note (may raise severity)
    T->>Y: analyst taps "Block 1h"
    Y->>W: active response (firewall-drop / netsh)
    Y->>T: contained, recorded in the case timeline
```

## Features

### Monitor
- **Overview**: severity KPIs, alerts per hour, live alert queue, machine status, quick IP reputation check.
- **Alerts**: triage (acknowledge, false positive, escalate), grouping of similar alerts, suppression rules, bulk actions, reputation for every public source IP.
- **Cases**: decision queues (*Needs decision · Auto-contained · Investigating · Closed*), timeline, notes, assignment, SLA countdown, playbook checklist.
- **Analytics and hunting**: trends, authentication activity, top attackers and targets, MITRE ATT&CK heatmap, and search by IP, user, file, hash or rule over 1 to 90 days.
- **Vulnerabilities**: CVEs from the Wazuh vulnerability detector, ranked *patch these first*.
- **File integrity**: one critical-file baseline for every machine (accounts, sudoers, SSH keys, cron, services, scheduled tasks, startup) with diffs.
- **Machines**: agent status, configuration score (CIS), maintenance windows, approval of new machines.

### Detect and respond
- **Detection engine**: 10 rules with editable thresholds, severity and response. One case per attacker, and host changes on the same machine within 2 h join one incident. False-positive memory and maintenance windows keep noise down.
- **Containment**: block a source IP through Wazuh active response (Linux `firewall-drop`, Windows `netsh`) for 10 min, 1 h or 24 h, with an allowlist. Own machines and private addresses are never blocked automatically.
- **Telegram decisions**: when a case recommends a block, the message carries *Block 1h*, *Block 24h* and *Skip* buttons. The bot checks that the person is linked, active and allowed to act for that client; buttons expire after 24 h.
- **Shuffle enrichment**: cases with indicators go to the *Yeam Case Enrichment* workflow (Shodan InternetDB, VirusTotal, OTX). The verdict is written to the case timeline and can only *raise* severity, never lower it.
- **Threat intelligence**: abuse.ch Feodo Tracker, ThreatFox and Emerging Threats, refreshed every 6 h and matched both in Yeam and inside Wazuh (CDB lists) against Sysmon network and DNS events.

### Investigate
- **Entity pages**: click any IP, machine or user to see its activity, related entities, cases, reputation and blocks.
- **Playbooks**: a checklist per case type; every tick is written to the case timeline.

### Measure
- **SLA per severity** (acknowledge and resolve targets) with on-track, at-risk and breached states and Telegram escalation.
- **Performance page**: MTTD, MTTA, MTTR, SLA compliance, opened vs closed, false-positive rate per rule with tuning advice, analyst workload.

### Report and notify
- **PDF security reports**: summary, key figures, recommended actions, activity chart, incidents, attackers, MITRE techniques, patch-first list, machines and file changes.
  - *Scheduled*: weekly (Monday) and monthly (1st) at the digest hour, sent once per period.
  - *On demand*: **Download PDF** or **Send to Telegram** on the Reports page, or `/report [client] [month]` in the bot.
  - *Audience*: client users get only their own client-safe report; analysts get their clients; admins get every client plus an all-clients overview.
- **Telegram**: one consistent layout for new incidents, escalations, SLA warnings, enrichment results, high-level alerts, the daily summary and platform health, with a link back to the dashboard. All values from logs are escaped.

### Platform
- Roles: **admin**, **analyst**, **client**. Required TOTP 2FA for staff, encrypted 2FA secrets, login rate limiting, audit log.
- HTTPS through Caddy, strict Content Security Policy, session idle timeout.
- Nightly encrypted backups with an off-machine copy, a watchdog with 13 health checks, data retention policies.
- English and Khmer interface, dark and light themes.

## Architecture

```mermaid
flowchart LR
  subgraph Endpoints
    A1[Windows agents]:::e
    A2[Linux agents]:::e
  end
  A1 & A2 -->|logs, FIM, Sysmon| WM[Wazuh manager]
  WM --> WI[(Wazuh indexer)]
  subgraph Yeam["Yeam Ops"]
    API[Dashboard API<br/>yeam-api]
    EN[Detection + enrichment<br/>yeam-enrich]
    NT[Telegram bot, digest, reports<br/>yeam-notify]
    DB[(SQLite)]
  end
  WI -->|alerts| API & EN
  EN <--> DB
  API <--> DB
  NT <--> DB
  EN -->|case indicators| SH[Shuffle SOAR]
  SH -->|Shodan, VirusTotal, OTX, AbuseIPDB| X((Internet))
  SH -->|verdict callback| API
  EN -->|active response, CDB lists| WM
  NT <-->|alerts, buttons, PDFs| TG[Telegram]
  Feeds[abuse.ch / Emerging Threats] --> EN
  Browser -->|HTTPS :8443| Caddy --> API
  classDef e fill:#eef,stroke:#88a
```

| Component | Role |
|---|---|
| `yeam-api` | FastAPI on `127.0.0.1:8001`; serves the dashboard at `/app/` and the REST API |
| `yeam-enrich` | Every 30 s: reputation lookups, detection engine, playbooks, FIM baseline, threat-intel refresh, SLA watch |
| `yeam-notify` | Telegram bot (commands and decision buttons), alerts, daily digest, scheduled PDF reports |
| `yeam-backup.timer` | Nightly backup, 14 days kept, encrypted copy for off-machine pull |
| `yeam-watchdog.timer` | Health checks every 5 min, Telegram to admins on failure and recovery |
| `yeam-maintenance.timer` | Weekly housekeeping (old raw logs, Shuffle job containers) |
| Caddy | HTTPS on `:8443` (internal CA). `:8000` only accepts the Shuffle callbacks and redirects everything else |

## Getting started

### Requirements
- Ubuntu 22.04 or 24.04 with Python 3.12
- Docker with the [Wazuh single-node deployment](https://documentation.wazuh.com/current/deployment-options/docker/wazuh-container.html)
- Optional: [Shuffle](https://shuffler.io/) for enrichment, a Telegram bot, API keys for VirusTotal and OTX
- For PDF reports: `sudo apt install libpango-1.0-0 libpangoft2-1.0-0 libharfbuzz-subset0`

### Install

```bash
git clone https://github.com/S23-S/Yeam-Ops.git
cd Yeam-Ops/backend
python3 -m venv venv && ./venv/bin/pip install -r requirements.txt
cp .env.example .env               # fill in the values, see Configuration
./venv/bin/uvicorn main:app --host 127.0.0.1 --port 8001
```

### Run as services

```bash
sudo cp ../infra/*.service ../infra/*.timer /etc/systemd/system/
sudo cp ../infra/Caddyfile /etc/caddy/Caddyfile        # set your server address first
sudo systemctl daemon-reload
sudo systemctl enable --now yeam-api yeam-enrich yeam-notify \
     yeam-backup.timer yeam-watchdog.timer yeam-maintenance.timer
```

### Connect the pieces
1. **Containment**: add the active-response commands from `infra/wazuh-active-response.xml` to the Wazuh manager.
2. **Threat intel in Wazuh**: add the two `<list>` lines described in [docs/DETECTION.md](docs/DETECTION.md).
3. **Shuffle enrichment**: put `SHUFFLE_API_KEY` (and optionally `VT_API_KEY`, `OTX_API_KEY`) in `backend/.env`, then run
   `./venv/bin/python ../infra/shuffle/build_workflow.py`. It creates the workflow and writes `SHUFFLE_CASE_WEBHOOK` for you.
4. **Telegram**: set `TELEGRAM_BOT_TOKEN`; an admin creates a link code for each user in *Admin → Users*, and the user sends `/start CODE` to the bot.

## Configuration

All settings live in `backend/.env` (template: [`backend/.env.example`](backend/.env.example)). Detection thresholds, SLAs, the report
schedule and response modes are edited in the dashboard under **Admin → Automation**.

| Variable | Purpose |
|---|---|
| `WAZUH_API_URL`, `WAZUH_API_USER`, `WAZUH_API_PASSWORD`, `WAZUH_API_CA` | Wazuh manager API and its CA |
| `WAZUH_INDEXER_URL`, `INDEXER_USER`, `INDEXER_PASSWORD`, `WAZUH_INDEXER_CA` | Wazuh indexer (OpenSearch) |
| `WAZUH_ENROLL_PASSWORD` | Agent enrollment password shown in the *add machine* wizard |
| `JWT_SECRET` | Session signing key (long random string) |
| `YEAM_DATA_KEY` | Fernet key that encrypts 2FA secrets at rest |
| `BACKUP_PASSPHRASE` | Encrypts the off-machine backup copy |
| `YEAM_API_URL`, `SHUFFLE_LOOKUP_WEBHOOK`, `SHUFFLE_CALLBACK_SECRET` | Shuffle IP-lookup workflow and its authenticated callback |
| `SHUFFLE_API_KEY`, `SHUFFLE_CASE_WEBHOOK` | *Optional.* Case enrichment workflow (the webhook is written by `build_workflow.py`) |
| `VT_API_KEY`, `OTX_API_KEY` | *Optional.* VirusTotal and AlienVault OTX keys, passed to Shuffle as workflow variables |
| `TELEGRAM_BOT_TOKEN` | *Optional.* Telegram bot for alerts, decisions, digest and reports |
| `YEAM_DASHBOARD_URL` | *Optional.* `https://` address of the dashboard, used for links in Telegram messages |
| `ABUSECH_AUTH_KEY` | *Optional.* Free key from [auth.abuse.ch](https://auth.abuse.ch/) to enable ThreatFox |

> **Never commit** `.env`, `*.db`, certificates, keys or backups. They are excluded by `.gitignore`.

## Operating Yeam Ops

| Task | Where |
|---|---|
| Add a client | *Admin → Users → Add client* creates the Wazuh group and shows the agent install command |
| Tune a noisy rule | *Performance → Detection rule quality*, then *Admin → Automation*, or add a suppression from the alert |
| Plan maintenance | *Machines → Maintenance* so installs and updates do not open cases |
| Report schedule | *Admin → Automation → Scheduled reports* (weekly / monthly, send a test) |
| One-off report | *Reports → Download PDF / Send to Telegram*, or `/report`, `/report <client>`, `/report month` in the bot |
| Windows process visibility | Run `infra/sysmon/install-sysmon.ps1` in an elevated PowerShell (optional) |
| Reset a user's 2FA | *Admin → Users*, or `./venv/bin/python manage.py reset-2fa <user>` on the server |
| Restore a backup | [docs/RESTORE.md](docs/RESTORE.md) |

### Telegram bot commands

| Command | Action |
|---|---|
| `/start CODE` | Link your Yeam account (code from an admin, *Admin → Users*) |
| `/report` | This week's PDF report(s) you are allowed to see |
| `/report month` | Last 30 days |
| `/report <client>` | One client only |
| `/help` | List the commands |
| `/stop` | Unlink and stop all messages |

## Security model

- **Tenant isolation**: every API call checks the user's role and client assignments. Client users only ever receive their own organisation's data, in a redacted form, including PDF reports.
- **Authentication**: bcrypt passwords, required TOTP for staff, encrypted 2FA secrets, rate-limited login, session idle timeout.
- **Automation safety**: containment never targets own machines or private ranges automatically. Telegram buttons verify the linked user, their client access, the case state and a 24 h expiry. Shuffle callbacks require a shared secret (constant-time compare) and may only raise severity.
- **Output safety**: all values taken from logs are escaped in the dashboard, Telegram messages and PDF reports.
- **Auditability**: logins, decisions, blocks, enrichment results and report deliveries are written to the audit log.
- **Transport**: HTTPS with a strict Content Security Policy; the plain-HTTP port only exposes the two callback paths.

## Development

```bash
cd backend
pip install -r requirements-dev.txt
python -m pytest -q tests                      # 70 tests
for f in static/*.js; do node --check "$f"; done
```

Tests use a throwaway database and fake Wazuh responses, so they never touch real data. They cover detection,
correlation, containment, SLA, threat intel, playbooks, entities, login security, SOAR callbacks, Telegram decisions,
PDF reports and message layouts. GitHub Actions runs them on every push.

The dashboard is dependency-free vanilla JavaScript under a strict CSP: no inline scripts or styles, self-hosted fonts
(Inter, Kantumruy Pro).

## Project structure

```
backend/
  main.py                 app, login, sessions, routers
  auth.py, security.py    roles, JWT, 2FA, rate limiting
  soc.py                  triage, suppressions, cases, SLA state
  detect.py               detection engine, playbook, automation settings
  respond.py              containment through Wazuh active response
  soar.py                 Shuffle enrichment callback, Telegram decision buttons
  intel.py                threat-intel feeds, Wazuh CDB sync
  entity.py, playbooks.py investigation pages and case checklists
  metrics.py              SOC performance and SLA escalation
  insights.py             analytics, vulnerabilities, FIM, hunting
  reports.py              report data (staff and client-safe views)
  report_pdf.py           PDF layout (WeasyPrint)
  report_delivery.py      scheduled and on-demand report delivery
  notifier.py, tgmsg.py   Telegram bot and message layouts
  enricher.py             background worker (yeam-enrich)
  backup.py, watchdog.py, retention.py, manage.py   operations
  static/                 dashboard (HTML, CSS, JS, fonts)
  tests/                  pytest suite
infra/
  *.service, *.timer      systemd units
  Caddyfile               HTTPS reverse proxy
  shuffle/                case-enrichment workflow builder and its Python step
  sysmon/                 optional Sysmon installer for Windows
  wazuh-active-response.xml
docs/                     DETECTION.md, RESTORE.md
```

## Documentation

- [docs/DETECTION.md](docs/DETECTION.md): detection rules, threat intel, Sysmon, SOAR enrichment, Telegram decisions, SLA
- [docs/RESTORE.md](docs/RESTORE.md): backups and restore
