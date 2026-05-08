#!/usr/bin/env bash
# Phase 5 — SQLite backup template
# EDIT the variables below for the target VPS, then deploy as /opt/scripts/backup.sh
set -euo pipefail

# === EDIT THESE ===
DB_PATH="/opt/apps/myapp/data/app.db"             # SQLite database path
SVC="myapp"
R2_BUCKET="myapp-backups"
R2_PREFIX="sqlite"
RETAIN_DAYS=30
# ==================

BACKUP_DIR="/var/backups/${SVC}/sqlite"
DATE=$(date +%F)
DUMP="${BACKUP_DIR}/${SVC}-${DATE}.db.gz"
TMP="${BACKUP_DIR}/${SVC}-${DATE}.db.tmp"

mkdir -p "$BACKUP_DIR"

# 1) Online backup via SQLite .backup (safe with live DB)
sqlite3 "$DB_PATH" ".backup '$TMP'"

# 2) Sanity-check the backup
sqlite3 "$TMP" "PRAGMA integrity_check;" | grep -q "^ok$" || {
  echo "$(date -Iseconds) BACKUP FAIL: integrity_check did not return 'ok'" >&2
  rm -f "$TMP"
  exit 1
}

# 3) Compress
gzip -9 < "$TMP" > "$DUMP"
rm -f "$TMP"
SIZE=$(du -h "$DUMP" | awk '{print $1}')

# 4) Upload to R2
if [ -f /root/.config/rclone/rclone.conf ]; then
  rclone copy "$DUMP" "r2:${R2_BUCKET}/${R2_PREFIX}/" --s3-no-check-bucket --quiet
  rclone delete "r2:${R2_BUCKET}/${R2_PREFIX}/" --min-age "${RETAIN_DAYS}d" --s3-no-check-bucket --quiet 2>/dev/null || true
fi

# 5) Prune local
find "$BACKUP_DIR" -name "${SVC}-*.db.gz" -mtime +${RETAIN_DAYS} -delete

# 6) Log
echo "$(date -Iseconds) backup OK: $DUMP ($SIZE)"
