#!/usr/bin/env bash
# PostgreSQL snapshot template: unique local object + locked R2 copy. Never deletes remote history.
set -euo pipefail
umask 077

# === EDIT THESE ===
DB="app_prod"
SVC="myapp"
R2_BUCKET="myapp-backups"
R2_PREFIX="postgres"
LOCAL_RETAIN_DAYS=14
# ==================

RCLONE_CONFIG=/root/.config/rclone/rclone.conf
BACKUP_DIR="/var/backups/${SVC}/postgres"
STAMP=$(date -u +%Y-%m-%dT%H%M%SZ)
DUMP="${BACKUP_DIR}/${DB}-${STAMP}.dump.gz"
REMOTE_DIR="r2:${R2_BUCKET}/${R2_PREFIX}"
BASE=$(basename "$DUMP")

exec 9>"/run/lock/${SVC}-postgres-backup.lock"
flock -n 9 || { echo "$(date -Iseconds) BACKUP FAIL: another run is active" >&2; exit 1; }
[ -f "$RCLONE_CONFIG" ] || { echo "$(date -Iseconds) BACKUP FAIL: missing $RCLONE_CONFIG" >&2; exit 1; }
command -v rclone >/dev/null || { echo "$(date -Iseconds) BACKUP FAIL: rclone missing" >&2; exit 1; }

mkdir -p "$BACKUP_DIR"
sudo -u postgres pg_dump -Fc "$DB" | gzip -9 > "$DUMP"

ENTRIES=$(gunzip -c "$DUMP" | pg_restore --list 2>/dev/null | grep -cv '^;')
if [ "$ENTRIES" -lt 1 ]; then
  echo "$(date -Iseconds) BACKUP FAIL: archive has no table-of-contents entries" >&2
  exit 1
fi

rclone copyto "$DUMP" "${REMOTE_DIR}/${BASE}" --s3-no-check-bucket --quiet
rclone lsf "$REMOTE_DIR" --files-only --s3-no-check-bucket | grep -Fxq "$BASE" || {
  echo "$(date -Iseconds) BACKUP FAIL: remote object verification failed" >&2
  exit 1
}

install -d -m 0700 /var/lib/vps-security
printf '%s %s\n' "$(date -Iseconds)" "${REMOTE_DIR}/${BASE}" > "/var/lib/vps-security/last-offsite-backup-${SVC}"
chmod 0600 "/var/lib/vps-security/last-offsite-backup-${SVC}"

find "$BACKUP_DIR" -type f -name "${DB}-*.dump.gz" -mtime "+${LOCAL_RETAIN_DAYS}" -delete
SIZE=$(du -h "$DUMP" | awk '{print $1}')
echo "$(date -Iseconds) backup OK: $BASE ($SIZE, $ENTRIES entries), remote verified"
