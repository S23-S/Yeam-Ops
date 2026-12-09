# Yeam Ops: backup and restore

## What is backed up
Every night at 02:00 Cambodia time (and at boot if a run was missed) `yeam-backup.timer` runs
`backend/backup.py`:

| Item | Why |
|---|---|
| `yeam.db` (online, consistent copy) | users, cases, timelines, audit log, settings |
| `.env` | Wazuh/indexer passwords, Telegram token, JWT secret, `YEAM_DATA_KEY` (2FA secrets), `BACKUP_PASSPHRASE` |
| Wazuh manager config | including the active-response block entries |
| Every client group's `agent.conf` | including the FIM baseline |

* On the VM: `~/yeam-backups/yeam-YYYYMMDD-HHMMSS.tar.gz` (chmod 600, 14 days kept) plus an AES-256
  encrypted copy `*.tar.gz.gpg`; `latest.tar.gz.gpg` is the newest.
* Off the VM: the Windows task **"Yeam Ops backup pull"** downloads `latest.tar.gz.gpg` daily at 09:00
  and 15 min after logon into `%USERPROFILE%\YeamBackups` (30 kept, log in `pull.log`). Its SSH key
  can only run `infra/backup_fetch.sh` (no shell, no forwarding).
* The watchdog alerts admins on Telegram if the backup is older than 36 h or the PC has not
  downloaded a newer copy for 48 h.

The **backup passphrase is kept in your password manager**. Without it the off-machine copies cannot be
opened; keep it somewhere that does not depend on this VM.

## Check a backup
On the VM: `cd ~/Yeam-Ops/backend && venv/bin/python backup.py --verify`

## Restore on the same VM (database damaged, bad change)
```sh
sudo systemctl stop yeam-api yeam-enrich yeam-notify
cd /tmp && tar -xzf ~/yeam-backups/yeam-<stamp>.tar.gz
cp ~/Yeam-Ops/backend/yeam.db ~/yeam.db.before-restore
cp /tmp/yeam-<stamp>/yeam.db ~/Yeam-Ops/backend/yeam.db
sudo systemctl start yeam-api yeam-enrich yeam-notify
```

## Restore from the off-machine copy (VM lost)
1. Rebuild the VM: Wazuh (wazuh-docker single-node), Shuffle, this repository, a Python venv with
   `backend/requirements.txt`, and the services in `infra/` (`yeam-api`, `yeam-enrich`, `yeam-notify`,
   backup and watchdog timers, `Caddyfile`).
2. Decrypt the newest copy (Git Bash has `gpg`):
   `gpg --decrypt yeam-<stamp>.tar.gz.gpg > restore.tar.gz` (asks for the backup passphrase)
3. Extract it and put back:
   * `yeam.db` -> `backend/yeam.db`
   * `env` -> `backend/.env` (`chmod 600`); the same `YEAM_DATA_KEY` keeps existing 2FA working
   * `wazuh_manager.conf` -> wazuh-docker `config/wazuh_cluster/wazuh_manager.conf`
   * `wazuh_groups.json`: each group's `agent.conf` (the FIM baseline is re-applied automatically
     within 10 minutes if it is on)
4. Re-enrol agents if the manager was rebuilt, start the services, and check
   **Admin > Automation > Platform health**: every line should be green.

## Lost access
* Lost phone (2FA): another admin uses **Reset 2FA** on the user; or on the VM:
  `venv/bin/python manage.py reset-2fa USERNAME`
* Lost password: `venv/bin/python manage.py set-password USERNAME`
