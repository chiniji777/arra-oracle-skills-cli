#!/usr/bin/env bash
# SQLite snapshot template: online copy + integrity check + locked R2 copy. Never deletes remote history.
set -euo pipefail
umask 077

# === EDIT THESE ===
DB_PATH="/opt/apps/myapp/data/app.db"
SVC="myapp"
R2_BUCKET="myapp-backups"
R2_PREFIX="sqlite"
LOCAL_RETAIN_DAYS=14
# ==================

RCLONE_CONFIG=/root/.config/rclone/rclone.conf
BACKUP_DIR="/var/backups/${SVC}/sqlite"
STAMP=$(date -u +%Y-%m-%dT%H%M%SZ)
DUMP="${BACKUP_DIR}/${SVC}-${STAMP}.db.gz"
TMP="${BACKUP_DIR}/${SVC}-${STAMP}.db.tmp"
REMOTE_DIR="r2:${R2_BUCKET}/${R2_PREFIX}"
BASE=$(basename "$DUMP")

exec 9>"/run/lock/${SVC}-sqlite-backup.lock"
flock -n 9 || { echo "$(date -Iseconds) BACKUP FAIL: another run is active" >&2; exit 1; }
[ -f "$DB_PATH" ] || { echo "$(date -Iseconds) BACKUP FAIL: database missing" >&2; exit 1; }
[ -f "$RCLONE_CONFIG" ] || { echo "$(date -Iseconds) BACKUP FAIL: missing $RCLONE_CONFIG" >&2; exit 1; }
command -v rclone >/dev/null || { echo "$(date -Iseconds) BACKUP FAIL: rclone missing" >&2; exit 1; }

mkdir -p "$BACKUP_DIR"
trap 'rm -f "$TMP"' EXIT
sqlite3 "$DB_PATH" ".backup '$TMP'"
sqlite3 "$TMP" 'PRAGMA integrity_check;' | grep -qx 'ok' || {
  echo "$(date -Iseconds) BACKUP FAIL: SQLite integrity check failed" >&2
  exit 1
}
gzip -9 < "$TMP" > "$DUMP"
rm -f "$TMP"

rclone copyto "$DUMP" "${REMOTE_DIR}/${BASE}" --s3-no-check-bucket --quiet
rclone lsf "$REMOTE_DIR" --files-only --s3-no-check-bucket | grep -Fxq "$BASE" || {
  echo "$(date -Iseconds) BACKUP FAIL: remote object verification failed" >&2
  exit 1
}

install -d -m 0700 /var/lib/vps-security
printf '%s %s\n' "$(date -Iseconds)" "${REMOTE_DIR}/${BASE}" > "/var/lib/vps-security/last-offsite-backup-${SVC}"
chmod 0600 "/var/lib/vps-security/last-offsite-backup-${SVC}"

find "$BACKUP_DIR" -type f -name "${SVC}-*.db.gz" -mtime "+${LOCAL_RETAIN_DAYS}" -delete
SIZE=$(du -h "$DUMP" | awk '{print $1}')
echo "$(date -Iseconds) backup OK: $BASE ($SIZE), integrity and remote object verified"
