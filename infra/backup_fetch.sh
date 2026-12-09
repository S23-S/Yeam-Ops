#!/bin/sh
# Forced command for the backup-pull SSH key: stream the newest ENCRYPTED backup and nothing else.
# (authorized_keys: command="/home/yeam/Yeam-Ops/infra/backup_fetch.sh",restrict ssh-ed25519 ...)
f=/home/yeam/yeam-backups/latest.tar.gz.gpg
[ -s "$f" ] || { echo "no encrypted backup yet" >&2; exit 2; }
cat "$f" && date +%s > /home/yeam/yeam-backups/.last_fetch
