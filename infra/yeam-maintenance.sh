#!/bin/sh
# Weekly housekeeping (root, yeam-maintenance.timer):
#  1. delete Wazuh's compressed raw alert logs older than LOGS_DAYS (default 365)
#  2. remove finished Shuffle job containers older than 7 days (only Shuffle's own job names)
#  3. remove dangling Docker images (layers no image uses any more)
# Result: /var/lib/yeam/maintenance.json (shown on Admin > Automation).
set -u
LOGS_DAYS=365
[ -f /home/yeam/Yeam-Ops/backend/retention.env ] && . /home/yeam/Yeam-Ops/backend/retention.env
MANAGER=single-node-wazuh.manager-1
now=$(date +%s)

logs=$(docker exec "$MANAGER" sh -c "find /var/ossec/logs/alerts /var/ossec/logs/archives -type f -name '*.gz' -mtime +$LOGS_DAYS -print -delete 2>/dev/null | wc -l" 2>/dev/null || echo 0)

containers=0
for line in $(docker ps -a --filter status=exited --format '{{.ID}}|{{.Names}}'); do
  id=${line%%|*}; name=${line#*|}
  case "$name" in
    shuffle-tools_*|http_*|email_*|shuffle-ai_*|shuffle-subflow_*|shufflehealthcheck_*|shuffle-workers.*) ;;
    *) continue ;;
  esac
  finished=$(date -d "$(docker inspect -f '{{.State.FinishedAt}}' "$id")" +%s 2>/dev/null || echo "$now")
  if [ $((now - finished)) -gt 604800 ]; then docker rm "$id" >/dev/null 2>&1 && containers=$((containers + 1)); fi
done

before=$(docker system df --format '{{.Type}} {{.Size}}' | awk '/Images/{print $2}')
docker image prune -f >/dev/null 2>&1
after=$(docker system df --format '{{.Type}} {{.Size}}' | awk '/Images/{print $2}')
disk=$(df --output=pcent / | tail -1 | tr -dc 0-9)

mkdir -p /var/lib/yeam
printf '{"at": %s, "logs_days": %s, "raw_logs_deleted": %s, "containers_removed": %s, "images_before": "%s", "images_after": "%s", "disk_percent": %s}\n' \
  "$now" "$LOGS_DAYS" "${logs:-0}" "$containers" "$before" "$after" "${disk:-0}" > /var/lib/yeam/maintenance.json
chmod 644 /var/lib/yeam/maintenance.json
cat /var/lib/yeam/maintenance.json
