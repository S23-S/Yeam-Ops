# Detection, response, investigation and SOC performance

## Detection rules (Admin → Automation)
| Rule | Fires on | Default |
|---|---|---|
| Critical alert | Any alert at or above level 12 (not posture/vuln scans, not Sysmon, not intel hits) | critical, recommend block |
| Brute force | ≥10 failed logins from one IP in 5 min | high, auto-block |
| Login after failures | Successful login from an IP that just failed ≥3 times | critical, recommend |
| Security tool disabled | Defender / AV / audit tampering (T1562) | high |
| Privilege change | New user, added to admins/sudo (T1098, T1136) | high |
| Known malicious IP | AbuseIPDB score ≥75 | high (90+ critical), auto-block |
| Threat-intel match | IP, domain or hash on a threat-intel feed | critical, recommend |
| Suspicious process (Sysmon) | Wazuh Sysmon rule at level ≥10 (encoded PowerShell, Office spawning shells, LSASS access...) | high |
| Critical file changed | FIM change under the critical-file baseline | high |
| Machine offline | Approved machine silent ≥10 min | medium |

Host-level rules (file, privilege, evasion, Sysmon) on the same machine within 2 h join one case.

## Threat-intel feeds
Downloaded every 6 h by `yeam-enrich` (`intel.py`):
- **abuse.ch Feodo Tracker**: botnet C2 IPs (no key)
- **Emerging Threats compromised IPs** (no key)
- **abuse.ch ThreatFox**: IPs, domains, file hashes. Needs a free Auth-Key from https://auth.abuse.ch/ —
  add `ABUSECH_AUTH_KEY=...` to `backend/.env`, restart `yeam-enrich`, then Admin → Automation → *Refresh feeds now*.

Two places match:
1. **Yeam** checks every alert's source/destination IP, DNS query and file hashes.
2. **Wazuh** checks raw Sysmon network (event 3) and DNS (event 22) events, which are level 0 and never become
   alerts otherwise. Yeam writes CDB lists `etc/lists/yeam-intel-ip` and `yeam-intel-domains` plus
   `etc/rules/yeam_intel_rules.xml` (rules 100710/100711, level 12) through the Wazuh API, then restarts the
   manager, at most once a day and only when the lists changed. The two `<list>` lines are in
   `wazuh-docker/single-node/config/wazuh_cluster/wazuh_manager.conf` (`<ruleset>` section).

## Sysmon (Windows)
The agent baseline (Admin → Automation → File integrity baseline, v3) already makes every Windows agent read
`Microsoft-Windows-Sysmon/Operational`. Install Sysmon on each Windows machine, in an **elevated** PowerShell:

    powershell -ExecutionPolicy Bypass -File infra\sysmon\install-sysmon.ps1

The script downloads Sysmon from Microsoft Sysinternals, checks its Microsoft signature, and installs it with
`infra/sysmon/yeam-sysmon.xml` (processes, outbound connections, LSASS access, autostart files and registry, DNS;
browser/Windows Update noise excluded). Run it again to update the config.

## Investigation
- **Entities**: every IP, machine and user name in Alerts, Hunt and case/alert drawers is clickable and opens its
  page: alerts over time, related machines/users/IPs, what it triggered, cases, reputation, threat intel, blocks.
- **Playbooks**: each case type has a checklist in the case drawer; ticks go to the case timeline (and so to
  reports). Resolving with unticked steps asks for confirmation.

## SOC performance (Performance page)
SLA per severity (acknowledge / resolve; admins edit targets), MTTD/MTTA/MTTR medians, SLA compliance,
false-positive rate per rule with tuning advice, analyst workload, at-risk/breached list. Telegram warns the
assignee at 80 % of the SLA and on breach (once per case and stage).

## SOAR: Shuffle case enrichment
Every new automatic case whose alerts contain a public IP, a domain or a file hash is sent to the Shuffle workflow
**Yeam Case Enrichment** (`SHUFFLE_CASE_WEBHOOK`). The workflow looks the indicators up in Shodan InternetDB,
VirusTotal (at most 4 lookups per case, free-tier friendly) and AlienVault OTX, then calls back
`POST /respond/case-update` with the `X-Yeam-Secret` header.

- The note is added to the case timeline (`🤖 Shuffle enrichment · verdict · details`) and to the audit log.
- Severity can only be **raised**, and only on open cases; a raise is announced on Telegram.
- Create or update the workflow with `venv/bin/python ../infra/shuffle/build_workflow.py` (needs `SHUFFLE_API_KEY`;
  `VT_API_KEY` / `OTX_API_KEY` become Shuffle workflow variables, never part of the workflow code).

## Telegram decisions
When a case recommends blocking its source IP, the Telegram message carries **Block 1h**, **Block 24h** and **Skip**.
A tap is accepted only from a chat linked to an active admin or analyst who has access to that client, only while the
case is open and still awaiting a decision, and only within 24 h of the case being opened. The block goes through the
same containment path as the dashboard (allowlist, own machines and private ranges are refused) and is recorded in
the case timeline and audit log; the buttons are then removed and the outcome is posted as a reply.

## Reports (PDF)
Weekly (Monday) and monthly (1st) PDF security reports are sent on Telegram at the digest hour, once per period
(*Admin → Automation → Scheduled reports*). Admins receive an all-clients overview plus every client's report,
analysts their assigned clients, client users only their own organisation in the client-safe version. Reports can
also be downloaded or sent from the Reports page, or requested in the bot with `/report [client] [month]`.
