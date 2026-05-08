#!/usr/bin/env bash
# Phase 5 — Postgres backup template
# EDIT the variables below for the target VPS, then deploy as /opt/scripts/backup.sh
set -euo pipefail

# === EDIT THESE ===
DB="garage_prod"                                  # postgres database name
SVC="vip-garage"                                   # used in backup dir + log + R2 prefix
R2_BUCKET="vipgarage-backups"                     # R2 bucket name (create first via CF dashboard)
R2_PREFIX="postgres"                              # subdirectory inside the bucket
RETAIN_DAYS=30                                    # local + R2 retention
# ==================

BACKUP_DIR="/var/backups/${SVC}/postgres"
DATE=$(date +%F)
DUMP="${BACKUP_DIR}/${DB}-${DATE}.dump.gz"

mkdir -p "$BACKUP_DIR"

# 1) Dump + compress
sudo -u postgres pg_dump -Fc "$DB" | gzip -9 > "$DUMP"
SIZE=$(du -h "$DUMP" | awk '{print $1}')

# 2) Sanity-check the dump (must list at least one TOC entry)
ENTRIES=$(gunzip -c "$DUMP" | pg_restore --list 2>/dev/null | grep -cv "^;")
if [ "$ENTRIES" -lt 1 ]; then
  echo "$(date -Iseconds) BACKUP FAIL: $DUMP has no TOC entries" >&2
  exit 1
fi

# 3) Upload to R2 (uncomment after rclone configured + bucket created)
if [ -f /root/.config/rclone/rclone.conf ]; then
  rclone copy "$DUMP" "r2:${R2_BUCKET}/${R2_PREFIX}/" --s3-no-check-bucket --quiet
  # Prune R2 too (keep last RETAIN_DAYS days)
  rclone delete "r2:${R2_BUCKET}/${R2_PREFIX}/" --min-age "${RETAIN_DAYS}d" --s3-no-check-bucket --quiet 2>/dev/null || true
fi

# 4) Prune local
find "$BACKUP_DIR" -name "${DB}-*.dump.gz" -mtime +${RETAIN_DAYS} -delete

# 5) Log
echo "$(date -Iseconds) backup OK: $DUMP ($SIZE, $ENTRIES entries)"
