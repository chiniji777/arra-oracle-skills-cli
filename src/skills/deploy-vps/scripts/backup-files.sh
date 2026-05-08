#!/usr/bin/env bash
# Phase 5 — File/directory backup template (rclone sync to R2)
# Use for: uploads/, media/, config/, anything not in a database
set -euo pipefail

# === EDIT THESE ===
SOURCE="/opt/apps/myapp/uploads"                  # directory to backup
SVC="myapp"
R2_BUCKET="myapp-backups"
R2_PREFIX="uploads"
# Note: rclone sync mirrors source → dest. Old/deleted files in dest will be removed.
# If you want history, switch to `rclone copy` + use --backup-dir for retention.
# ==================

if [ ! -d "$SOURCE" ]; then
  echo "$(date -Iseconds) BACKUP FAIL: $SOURCE does not exist" >&2
  exit 1
fi

if [ ! -f /root/.config/rclone/rclone.conf ]; then
  echo "$(date -Iseconds) BACKUP FAIL: rclone not configured at /root/.config/rclone/rclone.conf" >&2
  exit 1
fi

# Sync to R2
rclone sync "$SOURCE" "r2:${R2_BUCKET}/${R2_PREFIX}/" \
  --s3-no-check-bucket \
  --transfers 8 \
  --checkers 16 \
  --quiet

SIZE=$(du -sh "$SOURCE" | awk '{print $1}')
echo "$(date -Iseconds) backup OK: $SOURCE ($SIZE) → r2:${R2_BUCKET}/${R2_PREFIX}/"
